# seshcookie-rs Phase 3: Tower Layer and Service

**Goal:** Wire Phases 1 and 2 into a fully-functional Tower middleware that parses incoming `Cookie` headers, decodes and authenticates the session payload, exposes it to handlers via the request extensions, and emits the right `Set-Cookie` header (or none) on the response path — all framework-agnostic at the Tower level. Axum-specific extractor ergonomics land in Phase 4.

**Architecture:** Two new modules and a second public error surface.

- `src/config.rs` — `SessionConfig` struct with a `Default` impl and consuming-builder setters (matching the design plan's defaults). Re-exports `cookie::SameSite` because the config type stores one.
- `src/layer.rs` — `SessionLayer<T>` (implements `tower::Layer<S>`) plus `SessionService<S, T>` (implements `tower::Service<http::Request<B>>`). The layer owns `Arc<[DerivedKey]>`, `Arc<SessionConfig>`, and `Arc<ring::rand::SystemRandom>`. The service applies the request-side decrypt-and-insert-into-extensions step before delegating to the inner service, then applies `state::should_rewrite` on the way out and emits exactly one of: a fresh `Set-Cookie`, a delete cookie, or nothing. Cookie building uses `cookie::Cookie::build(...).removal()` for the delete case (empty value + `Max-Age=0` + far-past `Expires`). Set-Cookie emission always uses `HeaderMap::append`, never `insert`, so we coexist with any other middleware that also sets cookies.

Per-request state is `Arc<tokio::sync::Mutex<SessionState<T>>>` inserted into `http::Extensions`. A second `Arc` clone is retained on the response-path future so we can read the state back regardless of whether the handler mutated it. No `std::sync::Mutex` or `parking_lot`.

**Tech Stack (added this phase):** `cookie 0.18.1` (header parse, `CookieBuilder`, `SameSite`), `http 1.x` (`Request`, `Response`, `HeaderMap`), `tower 0.5.3` + `tower-layer 0.3` + `tower-service 0.3` (core middleware traits), optional `tracing 0.1` behind a `tracing` feature flag for structured diagnostics.

**Scope:** Phase 3 of 5.

**Codebase verified:** 2026-04-24. Start-of-phase expectation: Phases 1 and 2 are complete — `src/{keys,aead,envelope,codec,error,state}.rs` exist with all documented `pub(crate)` symbols, `Cargo.toml` has the Phase 1 dep set, and `src/lib.rs` declares `error`, `keys`, `aead`, `envelope`, `codec`, and `state` modules. No `config.rs` or `layer.rs` exists yet. No `tests/` directory. Investigator confirmed the `cookie`, `http`, `tower`, `tower-layer`, `tower-service` crates are not yet in Cargo.toml.

---

## Acceptance Criteria Coverage

This phase implements and completes:

### seshcookie-rs.AC1: Encrypt/decrypt round-trip (HTTP level)
- **seshcookie-rs.AC1.1 Success:** A payload inserted via `session.insert(t).await` on one request is readable via `session.get().await == Some(t.clone())` on a subsequent request replaying the cookie, for any `T: Serialize + DeserializeOwned + Clone + PartialEq`. *(HTTP-level verification; the handle methods themselves land in Phase 4. Phase 3 verifies the cookie-value round-trip through a `service_fn` handler that directly reads and writes via the `Arc<Mutex<SessionState<T>>>` stored in extensions.)*
- **seshcookie-rs.AC1.2 Success:** Round-trip preserves complex shapes: structs with nested types, `Vec<_>` fields, `Option<_>` fields, enum variants.
- **seshcookie-rs.AC1.3 Edge:** A payload serializing to 3.5 KB of JSON round-trips correctly and produces a cookie value under the 4 KB browser cap.
- **seshcookie-rs.AC1.4 Failure:** A single-byte flip anywhere in ciphertext, tag, or nonce causes AEAD authentication failure; handler sees `None`; no panic propagates.

### seshcookie-rs.AC2: Server-side expiry (HTTP level)
- **seshcookie-rs.AC2.1 Success:** A session issued at time T is still valid at `T + max_age - 1s`.
- **seshcookie-rs.AC2.2 Failure:** The same session is rejected at `T + max_age + 1s`; handler sees `None`; response emits a cookie-delete `Set-Cookie` to clean up the browser's stale cookie.
- **seshcookie-rs.AC2.4 Edge:** A browser-supplied cookie with a longer-than-configured `Max-Age` attribute does not extend server-side validity. *(Testable because seshcookie never reads the browser-facing `Max-Age`; authority is the authenticated `issued_at`.)*

### seshcookie-rs.AC3: Cookie rewrite discipline (HTTP level)
- **seshcookie-rs.AC3.1–6** (all six — the full decision table verified end-to-end as HTTP interactions).

### seshcookie-rs.AC4: Multi-key rotation (HTTP level)
- **seshcookie-rs.AC4.1–6** (all six — primary decrypt, fallback decrypt with migration emission, unknown-key cookie-delete, preserved `issued_at`, ordered fallbacks).

### seshcookie-rs.AC6: Silent fallback on malformed cookies
- **seshcookie-rs.AC6.6 Edge:** A `Cookie` header with multiple cookies (`a=1; session=...; b=2`) correctly extracts the configured one.
- **seshcookie-rs.AC6.7 Edge:** A request with two `Cookie` headers (RFC 6265 permits) is handled; both are scanned.

### seshcookie-rs.AC7: Configuration and defaults
- **seshcookie-rs.AC7.1 Success:** `SessionConfig::default()` produces: `cookie_name = "session"`, `path = "/"`, `domain = None`, `max_age = 24h`, `secure = true`, `http_only = true`, `same_site = SameSite::Lax`, `refresh_after = None`.
- **seshcookie-rs.AC7.2 Success:** Each setter accepts its value and the attribute is reflected in emitted `Set-Cookie` headers; setters return `Self`.
- **seshcookie-rs.AC7.6 Edge:** Emitted `Set-Cookie` on normal set omits `Max-Age` and `Expires` (browser session-cookie semantics).

### seshcookie-rs.AC8: Sliding refresh (HTTP level)
- **seshcookie-rs.AC8.1–5** (all five — HTTP-level verification that refresh fires iff threshold exceeded within max_age, and that rotation + refresh produce a single emission).

---

<!-- START_TASK_1 -->
### Task 1: Add Phase 3 dependencies and module declarations

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/Cargo.toml` — add the Phase 3 runtime deps and the optional `tracing` feature.
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs` — add `mod config; mod layer;` and re-export `SessionConfig`, `SessionLayer`, `SameSite` at the crate root.

**Implementation:**

Append to `[dependencies]` in `Cargo.toml`:

```toml
cookie = "0.18"
http = "1"
tower = { version = "0.5", features = ["util"] }
tower-layer = "0.3"
tower-service = "0.3"
tracing = { version = "0.1", optional = true }
```

Add a `[features]` section to `Cargo.toml`:

```toml
[features]
default = []
tracing = ["dep:tracing"]
```

Notes for the engineer:
- `tower` with `features = ["util"]` pulls in `tower::util::ServiceExt` useful for integration tests; the core `Layer`/`Service` traits come from `tower-layer` and `tower-service` which tower re-exports.
- The `dep:tracing` syntax (Cargo namespaced features, stabilized in Rust 1.60) prevents the optional dep name from leaking as an unqualified feature name.
- `tokio` is already declared in Phase 1 with `features = ["sync"]`; no change needed here — `tokio::sync::Mutex` is already available.
- Do not add `tower-cookies`, `tower-sessions`, `biscotti`, or `tower-http` — all explicitly forbidden by project `CLAUDE.md`.

In `src/lib.rs`, append (or insert in sort-order):

```rust
mod config;
mod layer;

pub use config::{SameSite, SessionConfig};
pub use layer::{SessionLayer, SessionService};
```

`SessionService` is public so that downstream users can name the middleware type (e.g., for boxed-service fallbacks); `SessionLayer` is the primary user-facing entry point.

**Verifies: None** (infrastructure only).

**Verification:**

After Task 2 creates `src/config.rs` and Task 3 creates `src/layer.rs`, the crate compiles. For Task 1 in isolation:

```bash
cargo tree --depth 1
```

Expected includes: `base64`, `cookie`, `http`, `ring`, `serde`, `serde_json`, `thiserror`, `tokio`, `tower`, `tower-layer`, `tower-service`, plus dev-deps `proptest`.

```bash
cargo check --features tracing
```

Expected: after Task 3, the `tracing` feature compiles too (not required to pass for Task 1).

**Commit:** `chore: add Phase 3 dependencies and declare config/layer modules`
<!-- END_TASK_1 -->

<!-- START_SUBCOMPONENT_A (tasks 2) -->
<!-- START_TASK_2 -->
### Task 2: SessionConfig with Default and consuming-builder setters

**Verifies:** seshcookie-rs.AC7.1, seshcookie-rs.AC7.2

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/config.rs`
- Tests inline in `src/config.rs` under `#[cfg(test)] mod tests { ... }`.

**Implementation:**

`SessionConfig` holds the per-layer cookie policy. The design specifies its `Default::default()` values (AC7.1) and that setters return `Self` (consuming builder, AC7.2). Fields are `pub(crate)` so `layer.rs` can read them but external users must go through setters.

```rust
//! Per-layer session policy: cookie attributes, expiry, and sliding refresh.
//!
//! All `SessionConfig` setters consume `self` and return `Self`, enabling a chained
//! builder style. `SessionConfig::default()` provides safe defaults suitable for
//! production deployments (`Secure`, `HttpOnly`, `SameSite::Lax`, 24h `max_age`).

use std::time::Duration;

pub use cookie::SameSite;

/// Cookie-policy configuration for a [`crate::SessionLayer`].
///
/// Construct a value via [`SessionConfig::default()`] and apply builder setters:
///
/// ```
/// use seshcookie::{SameSite, SessionConfig};
/// use std::time::Duration;
///
/// let config = SessionConfig::default()
///     .cookie_name("my_session")
///     .max_age(Duration::from_secs(60 * 60))
///     .same_site(SameSite::Strict);
/// assert_eq!(config.cookie_name_ref(), "my_session");
/// ```
///
/// # Defaults
///
/// | Field | Default |
/// |---|---|
/// | `cookie_name` | `"session"` |
/// | `path` | `"/"` |
/// | `domain` | `None` (host-scoped) |
/// | `max_age` | 24 hours |
/// | `secure` | `true` |
/// | `http_only` | `true` |
/// | `same_site` | `SameSite::Lax` |
/// | `refresh_after` | `None` (sliding refresh disabled) |
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub(crate) cookie_name: String,
    pub(crate) path: String,
    pub(crate) domain: Option<String>,
    pub(crate) max_age: Duration,
    pub(crate) secure: bool,
    pub(crate) http_only: bool,
    pub(crate) same_site: SameSite,
    pub(crate) refresh_after: Option<Duration>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            cookie_name: "session".to_string(),
            path: "/".to_string(),
            domain: None,
            max_age: Duration::from_secs(24 * 60 * 60),
            secure: true,
            http_only: true,
            same_site: SameSite::Lax,
            refresh_after: None,
        }
    }
}

impl SessionConfig {
    /// Set the cookie name. Default: `"session"`.
    #[must_use]
    pub fn cookie_name(mut self, name: impl Into<String>) -> Self {
        self.cookie_name = name.into();
        self
    }

    /// Set the cookie `Path` attribute. Default: `"/"`.
    #[must_use]
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// Set the cookie `Domain` attribute. Pass a host (e.g., `"example.com"`).
    /// Default: `None` (host-scoped).
    #[must_use]
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Clear the cookie `Domain` attribute — emit a host-scoped cookie.
    #[must_use]
    pub fn no_domain(mut self) -> Self {
        self.domain = None;
        self
    }

    /// Set the server-side session maximum age. Cookies older than this (by authenticated
    /// `issued_at`) are rejected and a cookie-delete is emitted.
    #[must_use]
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// Set the cookie `Secure` attribute (default `true`). Set to `false` only for local
    /// development over plain HTTP.
    #[must_use]
    pub fn secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    /// Set the cookie `HttpOnly` attribute. Default: `true`.
    #[must_use]
    pub fn http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }

    /// Set the cookie `SameSite` attribute. Default: `SameSite::Lax`.
    #[must_use]
    pub fn same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// Enable or disable sliding refresh. `Some(d)` rewrites the cookie with a bumped
    /// `issued_at` once the session is older than `d` (but still within `max_age`). `None`
    /// disables sliding refresh — the default.
    #[must_use]
    pub fn refresh_after(mut self, refresh_after: Option<Duration>) -> Self {
        self.refresh_after = refresh_after;
        self
    }

    // Getters — public, read-only accessors. Useful for downstream apps that need to
    // reflect the effective config (e.g., build a CSRF cookie matching the path/domain).

    /// Current cookie name.
    pub fn cookie_name_ref(&self) -> &str { &self.cookie_name }
    /// Current cookie path.
    pub fn path_ref(&self) -> &str { &self.path }
    /// Current cookie domain, if set.
    pub fn domain_ref(&self) -> Option<&str> { self.domain.as_deref() }
    /// Current server-side max-age.
    pub fn max_age_ref(&self) -> Duration { self.max_age }
    /// Current `Secure` flag.
    pub fn is_secure(&self) -> bool { self.secure }
    /// Current `HttpOnly` flag.
    pub fn is_http_only(&self) -> bool { self.http_only }
    /// Current `SameSite` attribute.
    pub fn same_site_ref(&self) -> SameSite { self.same_site }
    /// Current sliding refresh threshold, if set.
    pub fn refresh_after_ref(&self) -> Option<Duration> { self.refresh_after }
}

// Re-export `cookie_name` as a chaining-safe name. The setter above returns `Self`.
// Provide a getter method with the same name for the doc example (`config.cookie_name() == "my_session"`).
// Name clash: the doc above shows `config.cookie_name()` — rename getter to avoid collision.
```

**Naming note for the engineer:** The setter is `fn cookie_name(mut self, …) -> Self`. A bare `fn cookie_name(&self) -> &str` would clash with the setter's name. Resolve by suffixing all getters uniformly with `_ref`, keeping the builder-style setter naming. The `_ref` suffix is applied across all getters (including the `Copy`-returning ones like `max_age_ref`, `same_site_ref`, `refresh_after_ref`, `is_secure`, `is_http_only`) purely for API consistency — the suffix is slightly non-idiomatic for getters that return by value, but the alternative (mixing `max_age` and `cookie_name_ref` based on return type) is worse for discoverability. Engineers who prefer may drop `_ref` on strict-Copy getters (producing `max_age()`, `same_site()`, `refresh_after()`, `is_secure()`, `is_http_only()`) at the cost of naming asymmetry; this plan chooses uniformity.

**Testing:**

Tests must verify each AC case listed in "Verifies" above. Inline `#[cfg(test)]` module.

- **seshcookie-rs.AC7.1:** `SessionConfig::default()` produces every field at its documented default. Test asserts each field's value: `cookie_name == "session"`, `path == "/"`, `domain == None`, `max_age == Duration::from_secs(24 * 60 * 60)`, `secure == true`, `http_only == true`, `same_site == SameSite::Lax`, `refresh_after == None`.
- **seshcookie-rs.AC7.2 (setters return `Self`):** Chained-builder test: `let c = SessionConfig::default().cookie_name("s").path("/api").domain("x.test").max_age(Duration::from_secs(60)).secure(false).http_only(false).same_site(SameSite::Strict).refresh_after(Some(Duration::from_secs(30)));`. Assert each resulting field via its `_ref` getter. The `Self`-returning property is proved at compile time by the chain itself.
- **`no_domain` clears a previously-set domain:** `SessionConfig::default().domain("a.test").no_domain()` has `domain_ref() == None`.
- **Config is `Clone` and `Debug`:** trivially exercised by `let _ = format!("{c:?}"); let _ = c.clone();`.

Reflection of attributes in emitted `Set-Cookie` headers (the other half of AC7.2) is tested end-to-end in Task 4's integration tests.

Follow project testing patterns.

**Verification:**

```bash
cargo build
cargo test --lib config::
cargo clippy --all-targets --all-features -- -D warnings
```

Expected: build succeeds, all `config::tests::*` tests pass, clippy clean with both `--features tracing` and without.

**Commit:** `feat: add SessionConfig with builder setters and sensible defaults`
<!-- END_TASK_2 -->
<!-- END_SUBCOMPONENT_A -->

<!-- START_SUBCOMPONENT_B (tasks 3) -->
<!-- START_TASK_3 -->
### Task 3: SessionLayer, SessionService, request/response path

**Verifies:** seshcookie-rs.AC6.6, seshcookie-rs.AC6.7 (multi-cookie handling at service level; other ACs verified end-to-end in Task 4)

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/layer.rs`
- Unit tests for the cookie-header parsing helper go inline in this file. Full-stack integration tests live in Task 4.

**Implementation:**

Layer out the module in four logical sections: (1) types, (2) `SessionLayer::new`, (3) `Layer` impl, (4) `Service` impl. Keep helper functions private to the module.

```rust
//! Tower [`Layer`] and [`Service`] wiring. This module is framework-agnostic — Axum
//! ergonomics are layered on top in `src/extract.rs` (Phase 4).
//!
//! # Model
//!
//! - [`SessionLayer<T>`] is constructed once per application startup from a
//!   [`SessionKeys`](crate::SessionKeys) and a [`SessionConfig`](crate::SessionConfig).
//!   It derives the [`DerivedKey`] list eagerly (HKDF per key) and primes the OS RNG
//!   so the request path never blocks on `SystemRandom` initialization.
//! - [`SessionService<S, T>`] wraps an inner Tower service. Its `Service::call`
//!   decrypts the incoming cookie (if any), deserializes the JSON payload as `T`,
//!   inserts a `Arc<tokio::sync::Mutex<SessionState<T>>>` into the request extensions,
//!   delegates to the inner service, and — on the response path — consults
//!   `should_rewrite` and appends exactly one `Set-Cookie` header if warranted.

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use http::{HeaderValue, Request, Response};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::Mutex;
use tower::{Layer, Service};

use crate::aead::{self, DerivedKey};
use crate::config::SessionConfig;
use crate::envelope;
use crate::error::BuildError;
use crate::keys::SessionKeys;
use crate::state::{self, DecodedCookie, RewriteAction, SessionState};

/// A Tower [`Layer`] producing a [`SessionService`] wrapping an inner service.
///
/// Each `SessionLayer<T>` is parameterized by a typed session payload `T`. Multiple
/// layers with distinct `T`s and distinct cookie names may be composed on the same
/// service stack.
///
/// See [the crate root](crate) for a quickstart example.
pub struct SessionLayer<T> {
    inner: Arc<Inner>,
    _phantom: PhantomData<fn() -> T>,
}

struct Inner {
    keys: Arc<[DerivedKey]>,
    config: Arc<SessionConfig>,
    rng: Arc<SystemRandom>,
}

impl<T> Clone for SessionLayer<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _phantom: PhantomData,
        }
    }
}

// `SessionLayer` is `Send + Sync` unconditionally — `T` only appears in `PhantomData<fn() -> T>`.

impl<T> SessionLayer<T> {
    /// Build a new layer from a validated key list and a config.
    ///
    /// Returns [`BuildError`] if any additional policy-level validation fails. Today
    /// this function is infallible beyond the per-key validation that already happened
    /// inside [`SessionKeys::new`]; the `Result` is retained for forward compatibility.
    ///
    /// At construction time this function:
    /// 1. Derives each IKM in `keys` via HKDF-SHA256 (see [`DerivedKey::derive`]) and
    ///    stores the resulting [`DerivedKey`] list in `Arc<[_]>`.
    /// 2. Constructs a single [`SystemRandom`] and primes it with a one-byte `fill`
    ///    — this forces OS RNG initialization out of the request path, where the
    ///    first `fill` call can otherwise block.
    pub fn new(keys: SessionKeys, config: SessionConfig) -> Result<Self, BuildError> {
        let derived: Vec<DerivedKey> = keys
            .ikm_in_order()
            .map(DerivedKey::derive)
            .collect();
        let derived: Arc<[DerivedKey]> = derived.into();

        let rng = SystemRandom::new();
        // Prime the OS RNG so the first request-path seal doesn't block.
        let mut prime = [0u8; 1];
        rng.fill(&mut prime)
            .expect("OS RNG init is required for any subsequent seal; failure here is fatal");

        Ok(Self {
            inner: Arc::new(Inner {
                keys: derived,
                config: Arc::new(config),
                rng: Arc::new(rng),
            }),
            _phantom: PhantomData,
        })
    }
}

impl<S, T> Layer<S> for SessionLayer<T> {
    type Service = SessionService<S, T>;

    fn layer(&self, inner: S) -> Self::Service {
        SessionService {
            inner,
            layer: Arc::clone(&self.inner),
            _phantom: PhantomData,
        }
    }
}

/// The wrapped service produced by [`SessionLayer::layer`].
pub struct SessionService<S, T> {
    inner: S,
    layer: Arc<Inner>,
    _phantom: PhantomData<fn() -> T>,
}

impl<S: Clone, T> Clone for SessionService<S, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            layer: Arc::clone(&self.layer),
            _phantom: PhantomData,
        }
    }
}

/// Extract the configured cookie value from all `Cookie` headers on a request. Handles
/// the multiple-headers case (RFC 6265 permits two) and the multiple-cookies-in-one-header
/// case (`a=1; session=xyz; b=2`).
///
/// Returns the first match on the first matching header. Malformed individual cookies are
/// silently skipped — a bad sibling cookie never prevents the good session cookie from
/// being found.
fn extract_session_cookie_value(
    headers: &http::HeaderMap,
    cookie_name: &str,
) -> Option<String> {
    for hval in headers.get_all(http::header::COOKIE) {
        let Ok(s) = hval.to_str() else { continue };
        for parsed in cookie::Cookie::split_parse_encoded(s.to_string()) {
            let Ok(c) = parsed else { continue };
            if c.name() == cookie_name {
                return Some(c.value().to_string());
            }
        }
    }
    None
}

/// Build the `Set-Cookie` for a normal session set. Omits `Max-Age` and `Expires` so the
/// cookie is a browser session cookie (AC7.6). `Secure`, `HttpOnly`, `SameSite`, `Path`,
/// and optional `Domain` reflect the config.
fn build_set_cookie<'a>(config: &'a SessionConfig, value: String) -> cookie::Cookie<'a> {
    let mut builder = cookie::Cookie::build((config.cookie_name.clone(), value))
        .path(config.path.clone())
        .secure(config.secure)
        .http_only(config.http_only)
        .same_site(config.same_site);
    if let Some(d) = &config.domain {
        builder = builder.domain(d.clone());
    }
    builder.build()
}

/// Build the cookie-delete `Set-Cookie`: empty value, `Max-Age=0`, `Expires` in the past,
/// matching `Path`/`Domain` of the set (AC3.5).
fn build_delete_cookie(config: &SessionConfig) -> cookie::Cookie<'_> {
    let mut builder = cookie::Cookie::build((config.cookie_name.clone(), ""))
        .path(config.path.clone())
        .secure(config.secure)
        .http_only(config.http_only)
        .same_site(config.same_site)
        .removal(); // sets value="", Max-Age=0, Expires in distant past
    if let Some(d) = &config.domain {
        builder = builder.domain(d.clone());
    }
    builder.build()
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl<S, T, ReqBody, ResBody> Service<Request<ReqBody>> for SessionService<S, T>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    S::Error: Send,
    T: serde::Serialize + serde::de::DeserializeOwned + Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        // Canonical "move the proven-ready service into the future" pattern.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let layer = Arc::clone(&self.layer);

        Box::pin(async move {
            let now = SystemTime::now();
            let (mut parts, body) = req.into_parts();

            // REQUEST PATH --------------------------------------------------------
            let cookie_value =
                extract_session_cookie_value(&parts.headers, &layer.config.cookie_name);

            let decoded: Option<DecodedCookie<T>> = cookie_value.as_ref().and_then(|v| {
                let (issued_at, payload_json, key_idx) =
                    crate::codec::decode_cookie(&layer.keys, v)?;
                let payload: T = serde_json::from_slice(&payload_json).ok()?;
                // Reconstruct the layer-1 plaintext from the decoded issued_at + bytes,
                // then SHA-256 it for the response-path hash-compare.
                let layer1 = envelope::encode_envelope(issued_at, &payload_json);
                let plaintext_hash = state::sha256(&layer1);
                Some(DecodedCookie {
                    payload,
                    issued_at,
                    plaintext_hash,
                    decrypt_key_index: key_idx,
                })
            });

            let had_incoming_cookie = cookie_value.is_some();
            let malformed_cookie_present = had_incoming_cookie && decoded.is_none();

            let state = SessionState::from_decrypt(decoded, layer.config.max_age, now);

            // Force a delete emission for malformed cookies (unknown key, bad JSON, ...).
            // The state carries `original_plaintext_hash = None` because decrypt failed,
            // so the decision function would return `None`. Override by seeding the
            // hash field with an arbitrary non-empty marker so the decision returns
            // `Delete`. In practice we set `needs_rewrite = true` and let the response
            // path emit a delete only when we know a cookie was present.
            let state = if malformed_cookie_present {
                SessionState {
                    payload: None,
                    issued_at: now,
                    // Placeholder: any non-None triggers the Delete branch of
                    // should_rewrite. The actual bytes never reach the wire.
                    original_plaintext_hash: Some([0u8; 32]),
                    decrypt_key_index: None,
                    mutated: false,
                    needs_rewrite: true,
                }
            } else {
                state
            };

            let state_arc = Arc::new(Mutex::new(state));
            parts.extensions.insert(Arc::clone(&state_arc));
            let req = Request::from_parts(parts, body);

            // HANDLER -------------------------------------------------------------
            let mut response = inner.call(req).await?;

            // RESPONSE PATH -------------------------------------------------------
            let action = {
                let guard = state_arc.lock().await;
                state::should_rewrite(
                    &*guard,
                    layer.config.max_age,
                    layer.config.refresh_after,
                    now,
                )
            };

            match action {
                RewriteAction::None => {}
                RewriteAction::Emit { plaintext, issued_at: _ } => {
                    let sealed = aead::seal(&layer.keys[0], &*layer.rng, &plaintext);
                    let b64 = BASE64_URL_SAFE_NO_PAD.encode(&sealed);
                    let cookie = build_set_cookie(&layer.config, b64);
                    let hval = HeaderValue::try_from(cookie.to_string())
                        .expect("cookie::Cookie::to_string produces valid header bytes");
                    response
                        .headers_mut()
                        .append(http::header::SET_COOKIE, hval);
                }
                RewriteAction::Delete => {
                    let cookie = build_delete_cookie(&layer.config);
                    let hval = HeaderValue::try_from(cookie.to_string())
                        .expect("cookie::Cookie::to_string produces valid header bytes");
                    response
                        .headers_mut()
                        .append(http::header::SET_COOKIE, hval);
                }
            }

            Ok(response)
        })
    }
}

#[cfg(feature = "tracing")]
use tracing as _tracing_used_guard; // silence unused-import if left unused
```

**Key implementation notes for the engineer:**

- The `PhantomData<fn() -> T>` variance: `fn() -> T` is covariant in `T` but makes neither `Send` nor `Sync` depend on `T`. The layer/service themselves are `Send + Sync` because `Arc<Inner>` is, and `T` never appears directly.
- The `Emit` branch uses `aead::seal` + base64 directly rather than `codec::encode_cookie` because the layer-1 plaintext has already been built by `should_rewrite` — re-encoding the envelope would either re-build the same bytes (wasteful) or risk drift if `effective_issued_at` differs from what `should_rewrite` decided.
- The `malformed_cookie_present` branch is the bridge between "decryption failed" and the design's "emit a cookie-delete to clean up browser state" (AC4.5, AC6.1-5 on unknown keys / bad JSON). `state::from_decrypt` handles the expired case specifically; this branch handles the other failure modes.
- `HeaderMap::append` (not `insert`) — critical so we coexist with other middleware that set cookies.
- Pre-priming the RNG with `rng.fill(&mut [0u8; 1])` at `SessionLayer::new` time forces OS RNG init at startup, not on the first request. The CLAUDE.md file explicitly mandates this.
- `#[cfg(feature = "tracing")]` gating of `tracing::*!()` call sites: feel free to add `tracing::trace!(...)` at entry/exit of the decrypt and emit blocks for diagnostics, but do not add them to the hot-path inner-call flow. The `_tracing_used_guard` re-export at the bottom of the file is a placeholder; remove it if no call sites exist after adding diagnostic events.

**Testing (inline unit tests):**

Tests must verify each AC case listed in "Verifies" above.

- **seshcookie-rs.AC6.6 (multi-cookie in one header):** Build a `http::HeaderMap` with a single `COOKIE` header value `"a=1; session=FIRST; b=2"`. `extract_session_cookie_value(&headers, "session")` returns `Some("FIRST")`.
- **seshcookie-rs.AC6.7 (multiple Cookie headers):** Build a `http::HeaderMap` with two `COOKIE` header entries: `"a=1"` and `"session=SECOND; b=2"`. `extract_session_cookie_value(&headers, "session")` returns `Some("SECOND")`.
- **Cookie name not present:** `extract_session_cookie_value` returns `None`.
- **Malformed individual cookie sibling:** `"a=\x01; session=OK"` — header-value level bad bytes cause the header's `.to_str()` to fail, yielding `None` from that header. If individual cookies inside a valid header string are malformed, those are skipped by `split_parse_encoded` which returns `Err(_)`; the good `session=OK` is still found.
- **`build_set_cookie` attribute reflection (AC7.6 via unit test):** Given a default `SessionConfig`, the built cookie's `.to_string()` contains `"Path=/"`, `"HttpOnly"`, `"Secure"`, `"SameSite=Lax"`, and does **not** contain `"Max-Age="` or `"Expires="`.
- **`build_delete_cookie` has `Max-Age=0` and past `Expires`:** the built cookie's `.to_string()` contains `"Max-Age=0"` and `"Expires=Thu, 01 Jan 1970 00:00:00 GMT"` (or the Web-compatible past-date the `removal()` helper picks).

Integration tests (end-to-end through the Tower service) live in Task 4.

Follow project testing patterns. Task-implementor generates actual test code at execution time.

**Verification:**

```bash
cargo build
cargo build --features tracing
cargo test --lib layer::
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Expected: both feature configurations build, unit tests pass, clippy clean.

**Commit:** `feat: add SessionLayer and SessionService with full request/response discipline`
<!-- END_TASK_3 -->
<!-- END_SUBCOMPONENT_B -->

<!-- START_SUBCOMPONENT_C (tasks 4) -->
<!-- START_TASK_4 -->
### Task 4: Tower-level integration tests (full decision table + HTTP semantics)

**Verifies:** seshcookie-rs.AC1.1, seshcookie-rs.AC1.2, seshcookie-rs.AC1.3, seshcookie-rs.AC1.4, seshcookie-rs.AC2.1, seshcookie-rs.AC2.2, seshcookie-rs.AC2.4, seshcookie-rs.AC3.1, seshcookie-rs.AC3.2, seshcookie-rs.AC3.3, seshcookie-rs.AC3.4, seshcookie-rs.AC3.5, seshcookie-rs.AC3.6, seshcookie-rs.AC4.1, seshcookie-rs.AC4.2, seshcookie-rs.AC4.3, seshcookie-rs.AC4.4, seshcookie-rs.AC4.5, seshcookie-rs.AC6.1, seshcookie-rs.AC6.3, seshcookie-rs.AC6.5, seshcookie-rs.AC7.2, seshcookie-rs.AC7.6, seshcookie-rs.AC8.1, seshcookie-rs.AC8.2, seshcookie-rs.AC8.3, seshcookie-rs.AC8.4, seshcookie-rs.AC8.5

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/src/layer.rs` — append `#[cfg(test)] mod integration_tests { ... }` at the bottom of the file. (Option B from the state-visibility discussion below; `tests/tower_integration.rs` is NOT created.)
- Modify: `/home/bpowers/src/seshcookie-rs/Cargo.toml` — add `[dev-dependencies]` entry `tokio = { version = "1", features = ["macros", "rt-multi-thread", "sync"] }` (runtime for `#[tokio::test(flavor = "multi_thread")]`). The runtime `tower` dep from Phase 3 Task 1 already provides `ServiceExt` via the `util` feature, so no dev-dep `tower` entry is added. `proptest` is already present from Phase 1.

**Implementation:**

The tests assemble a `tower::service_fn`-based inner service that reads the `Arc<Mutex<SessionState<T>>>` from extensions, optionally mutates it, and returns a plain `Response`. The `SessionLayer` wraps this inner service and the test issues an `http::Request` through `Service::call`. Assertions cover response headers and (where applicable) the cookie that was emitted.

Shared test harness:

```rust
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use std::convert::Infallible;

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use http::{HeaderValue, Request, Response};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tower::{Layer, Service, ServiceExt, service_fn};

use seshcookie::{SameSite, SessionConfig, SessionKeys, SessionLayer};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct User { id: u64, name: String }

// A tower `Service` built over a closure that has access to the session state.
fn build_service<F>(
    layer: SessionLayer<User>,
    handler: F,
) -> impl Service<Request<()>, Response = Response<String>, Error = Infallible> + Clone
where
    F: Fn(Arc<Mutex<seshcookie::__testing_internal::SessionState<User>>>) -> &'static str
        + Clone + Send + Sync + 'static,
{
    // ... construct inner service_fn and wrap with layer
}
```

**Note on state visibility:** Phase 3's `SessionState<T>` is `pub(crate)`. Integration tests live outside the crate (`tests/` directory), so they can't see crate-internal types directly. Three options:

- **Option A — re-export under a testing-only module:** Add in `src/lib.rs`:
  ```rust
  #[doc(hidden)]
  pub mod __testing_internal {
      pub use crate::state::SessionState;
  }
  ```
  Tests use `seshcookie::__testing_internal::SessionState<T>`. The `#[doc(hidden)]` prevents it from appearing in rustdoc and the name signals "do not use".

- **Option B — in-crate integration tests:** Put full-stack tests inside `src/layer.rs` under `#[cfg(test)] mod integration_tests { ... }` with real `http::Request`s. This is idiomatic for library crates that want to test crate-internal state through public APIs.

- **Option C — test only through the public Phase 4 `Session<T>` handle.** Defer full-stack Tower-level integration tests to Phase 4.

**Recommended:** **Option B** — in-crate integration tests inside `src/layer.rs`. This avoids the need for a `__testing_internal` export and keeps Phase 3 self-contained (Phase 4 extends coverage via the `Session<T>` extractor). Use `#[tokio::test]` (from the `tokio` dev-dep added in this task) under `flavor = "multi_thread"` where concurrency is exercised; otherwise default single-threaded is fine.

For this task, **all integration tests live under `#[cfg(test)] mod integration_tests { ... }` at the bottom of `src/layer.rs`**. `tests/tower_integration.rs` is NOT created.

Helper to build a valid signed cookie for a given payload, keys, and `issued_at`:

```rust
#[cfg(test)]
mod integration_tests {
    use super::*;

    // Build a sealed cookie value for a given payload/issued_at under the primary key.
    fn encode_as_cookie<T: serde::Serialize>(
        layer: &SessionLayer<T>,
        payload: &T,
        issued_at: SystemTime,
    ) -> String {
        let payload_json = serde_json::to_vec(payload).unwrap();
        let layer1 = crate::envelope::encode_envelope(issued_at, &payload_json);
        let sealed = crate::aead::seal(&layer.inner.keys[0], &*layer.inner.rng, &layer1);
        BASE64_URL_SAFE_NO_PAD.encode(&sealed)
    }

    fn build_request_with_cookie(cookie: &str, cookie_name: &str) -> Request<()> {
        Request::builder()
            .header(http::header::COOKIE, format!("{}={}", cookie_name, cookie))
            .body(())
            .unwrap()
    }
}
```

**Accessing `layer.inner.keys` / `layer.inner.rng`:** These are crate-internal private fields of `Arc<Inner>`. Add `pub(crate)` visibility on the `Inner` struct's fields and on `SessionLayer<T>::inner` so tests in `src/layer.rs` can use them. (Rust allows `#[cfg(test)]` modules at the bottom of `src/layer.rs` to access all private items in the module without any special annotation — `pub(crate)` isn't needed for same-module access.)

**Test cases:**

**End-to-end round-trip (AC1.1, AC1.2, AC1.3):**

- **`http_level_encrypt_decrypt_roundtrip_seshcookie_rs_ac1_1`:** Build a `SessionLayer<User>`. Wrap a `service_fn` that reads `ext.get::<Arc<Mutex<SessionState<User>>>>()`, locks it, asserts `payload == Some(u)` where `u` is the expected user, and returns a blank 200 response. Issue a request whose `Cookie` header contains `session=<fresh encode for u, issued_at=now>`. Assert response status is 200 (handler observed the user). Now issue a second request with the `Set-Cookie` value returned (after extracting it from the first request) — actually that test assembles two rounds: write-then-read. See below.
  - **Round 1:** request without cookie. Handler: `state.lock().await.payload = Some(User { id: 1, name: "a".into() })`. Assert response has exactly one `Set-Cookie` header; extract the cookie value from it.
  - **Round 2:** request carrying the returned cookie. Handler: read `state.lock().await.payload` and assert `== Some(User { id: 1, name: "a".into() })`. Assert response has **zero** `Set-Cookie` headers (AC3.1 — read-only).
- **`http_level_complex_payload_roundtrip_seshcookie_rs_ac1_2`:** Same pattern but `User` replaced by a complex type with nested struct, `Vec<_>`, `Option<_>`, and enum variants. Verify full-fidelity round-trip through the cookie.
- **`http_level_35kb_payload_cookie_under_4kb_seshcookie_rs_ac1_3`:** Build a payload whose `serde_json` output is ~3.5 KB. Encode via the same round-1-then-round-2 pattern. Assert the emitted `Set-Cookie` value (the `name=value` portion only) is under 4096 bytes. Round-trip yields the same payload.

**Tampered cookie (AC1.4):**

- **`http_level_tampered_cookie_handler_sees_none_seshcookie_rs_ac1_4`:** Insert a valid cookie. Parse its base64 value, flip one bit, re-encode, put into a second request's `Cookie` header. Handler observes `state.payload == None`. Assert response has exactly one `Set-Cookie` header that is a cookie-delete (empty value, `Max-Age=0`).

**Silent-fallback HTTP behavior (AC6.1, AC6.3, AC6.5):** These three design-level ACs are phrased as HTTP contracts ("handler sees `None`; request proceeds"; the unknown-key case additionally says "emits cookie-delete"). Phase 1's codec tests confirm the lower-layer `decode_cookie` returns `None` for each failure mode; these HTTP-level tests confirm the middleware's malformed-cookie branch actually surfaces `None` to the handler and emits a cleanup delete when the incoming cookie had any parseable bytes at all.

- **`http_level_non_base64_cookie_handler_sees_none_and_delete_emitted_seshcookie_rs_ac6_1`:** Build a request with `Cookie: session=@@@not-valid-base64@@@`. Handler observes `state.payload == None`. Response has exactly one `Set-Cookie` that is a cookie-delete (empty value, `Max-Age=0`, past `Expires`). Inner service returns 200 (request proceeds).
- **`http_level_aead_authentication_failure_handler_sees_none_and_delete_emitted_seshcookie_rs_ac6_3`:** Build a valid cookie, then flip a single byte inside the ciphertext region (not the nonce, not the tag specifically — any byte that forces AEAD auth to fail). Put the tampered base64 value into `Cookie: session=<tampered>`. Handler observes `None`; response emits a cookie-delete. (This test overlaps AC1.4 and AC4.5 but its `Verifies:` reference is AC6.3 specifically: the failure mode is "base64 decodes, AEAD fails" — distinct from "base64 doesn't decode" (AC6.1) and "AEAD succeeds with wrong version" (AC6.4) and "unknown key" (AC4.5).)
- **`http_level_bad_json_schema_handler_sees_none_and_delete_emitted_seshcookie_rs_ac6_5`:** Encode a cookie whose JSON payload is `serde_json::to_vec(&"just a string")?` (valid JSON but does not deserialize to the handler's `AppSession` struct — serde rejects a string where a struct is expected). The cookie passes AEAD and envelope decode but `serde_json::from_slice::<AppSession>` returns `Err`. The middleware's `decoded = cookie_value.and_then(|v| { ... serde_json::from_slice::<T>(&payload_json).ok()? ... })` path yields `None`, and the `malformed_cookie_present` branch in Phase 3 Task 3 forces `original_plaintext_hash = Some([0u8; 32])`, which leads to `RewriteAction::Delete`. Handler observes `None`; response has exactly one `Set-Cookie` that is a cookie-delete.

The three tests above prove the contract: any way a cookie can be "present but unusable" results in `None` at the handler plus a delete on the response. AC6.2 (too-short input) and AC6.4 (bad version) are implicitly covered by the same machinery — AC6.2 was explicitly unit-tested in Phase 3 Task 3's `extract_session_cookie_value`; AC6.4 was envelope-tested in Phase 1 Task 4.

**Server-side expiry (AC2.1, AC2.2, AC2.4):**

- **`http_level_session_valid_up_to_max_age_minus_1s_seshcookie_rs_ac2_1`:** This test requires threading a fixed `now` through the service. Because `SessionService::call` reads `SystemTime::now()` internally, this is the single hard spot in Phase 3 for testability — address by introducing a module-private `now_fn: Arc<dyn Fn() -> SystemTime + Send + Sync>` on `Inner` that defaults to `SystemTime::now` but can be swapped in tests. Add a `pub(crate) fn with_clock(self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self` on `SessionLayer` used only by tests (behind `#[cfg(any(test, feature = "test-util"))]`, or simpler: expose it only via a `pub(crate)` builder method). Build a cookie with `issued_at = T`; set clock to `T + 24h - 1s`; handler observes `Some(user)`; no delete emitted.
- **`http_level_session_expires_at_max_age_plus_1s_seshcookie_rs_ac2_2`:** Build cookie with `issued_at = T`; set clock to `T + 24h + 1s`; handler observes `None`; response has exactly one `Set-Cookie` (cookie-delete with `Max-Age=0`).
- **`http_level_browser_long_max_age_does_not_extend_seshcookie_rs_ac2_4`:** This AC is implicit in our design — we never read the browser's `Max-Age`. The test documents the property by issuing a request with the browser's perspective but ignoring it: send a `Cookie` header with the session cookie, the server's `max_age` is the authority (tested via the AC2.1/AC2.2 pair). Short test: assert that `extract_session_cookie_value` only reads name/value, never attributes (this is a statement about the `cookie::Cookie` type's behavior; a one-line test asserts `c.max_age()` returns `None` for a parsed request-side `Cookie`).

**Decision-table HTTP verification (AC3.1-6):**

- **`http_level_read_only_handler_emits_zero_set_cookie_seshcookie_rs_ac3_1`:** Request carries valid cookie. Handler only reads `state.lock().await.payload`. Response has zero `Set-Cookie` headers.
- **`http_level_insert_same_value_suppressed_seshcookie_rs_ac3_2`:** Handler does `state.lock().await.payload = Some(u); state.mutated = true;` where `u` equals the incoming payload. Response has zero `Set-Cookie` headers (hash compare).
- **`http_level_insert_different_value_emits_one_set_cookie_seshcookie_rs_ac3_3`:** Same as above but `u` differs from the incoming. Response has exactly one `Set-Cookie`. Decoding it yields the new payload.
- **`http_level_modify_noop_emits_zero_seshcookie_rs_ac3_4`:** Handler does `state.lock().await.mutated = true;` without touching payload. Response has zero `Set-Cookie` headers.
- **`http_level_clear_on_valid_cookie_emits_delete_seshcookie_rs_ac3_5`:** Handler sets `state.payload = None; state.mutated = true;` on a valid-cookie request. Response has exactly one `Set-Cookie`. Its value attribute is empty and it contains `Max-Age=0` plus a past `Expires`. Path and (if configured) Domain match the set path.
- **`http_level_clear_on_no_cookie_emits_zero_seshcookie_rs_ac3_6`:** Request has no cookie. Handler sets `state.payload = None; state.mutated = true;`. Response has zero `Set-Cookie` headers.

**Rotation (AC4.1-6):**

- **`http_level_primary_decrypt_no_emission_seshcookie_rs_ac4_1`:** Layer with single-key `SessionKeys::new(P)`. Incoming cookie sealed under `P`. Read-only handler. Response has zero `Set-Cookie` headers. Assert via handler introspection that `state.decrypt_key_index == Some(0)`.
- **`http_level_fallback_decrypt_emits_primary_encryption_seshcookie_rs_ac4_2_ac4_3`:** Layer with `SessionKeys::new(P).with_fallback(O).unwrap()`. Incoming cookie sealed under `O` (construct via low-level helpers that derive a key from `O` and seal). Read-only handler observes the payload (state.decrypt_key_index == Some(1)). Response has exactly one `Set-Cookie`. Decoding that emitted cookie with `SessionKeys::new(P)` alone succeeds (i.e., primary encryption). Decoding with `SessionKeys::new(O)` alone fails (proving it's no longer encrypted under O).
- **`http_level_rotation_emit_preserves_issued_at_seshcookie_rs_ac4_4`:** Layer with `SessionKeys::new(P).with_fallback(O)`. Incoming cookie sealed under `O` with `issued_at = T`. Handler only reads. The emitted cookie's decoded `issued_at == T` (same as incoming, not `now`). Test uses the injected clock to set `now != T` so the assertion is meaningful.
- **`http_level_unknown_key_returns_none_and_emits_delete_seshcookie_rs_ac4_5`:** Layer with `SessionKeys::new(P)`. Incoming cookie sealed under `X != P`. Handler observes `state.payload == None`. Response has exactly one `Set-Cookie` that is a cookie-delete.
- **`http_level_ordered_fallbacks_seshcookie_rs_ac4_6`:** Layer with `SessionKeys::new(P).with_fallbacks([O1, O2])`. Incoming cookie sealed under `O2`. Handler observes the payload and `state.decrypt_key_index == Some(2)`. Response emits one `Set-Cookie` (migration), and the emitted cookie decrypts under `P` alone.

**Multi-cookie-header edge cases (AC6.6, AC6.7):** Already tested as unit tests in Task 3. One full-stack test confirms the interaction:

- **`http_level_multiple_cookies_in_single_header_extracts_configured_seshcookie_rs_ac6_6`:** Request `Cookie: a=1; session=<valid>; b=2`. Handler observes the payload.
- **`http_level_multiple_cookie_headers_scanned_seshcookie_rs_ac6_7`:** Request with two separate `Cookie` headers: `a=1` and `session=<valid>; b=2`. Handler observes the payload.

**Config defaults reflection (AC7.2 end-to-end):**

- **`http_level_set_cookie_reflects_all_config_attributes_seshcookie_rs_ac7_2`:** Build `SessionConfig::default().cookie_name("CUSTOM").path("/api").domain("x.test").secure(false).http_only(false).same_site(SameSite::Strict)`. Issue a fresh-session request. Parse the emitted `Set-Cookie` value via `cookie::Cookie::parse`. Assert `c.name() == "CUSTOM"`, `c.path() == Some("/api")`, `c.domain() == Some("x.test")`, `c.secure() == Some(false)`, `c.http_only() == Some(false)`, `c.same_site() == Some(SameSite::Strict)`.

**AC7.6 — session cookie (no Max-Age, no Expires on normal set):**

- **`http_level_normal_set_has_no_max_age_no_expires_seshcookie_rs_ac7_6`:** After a fresh-session request, parse the `Set-Cookie` value: `c.max_age() == None && c.expires() == None` (browser session-cookie semantics — the cookie expires when the browser closes).

**Sliding refresh HTTP-level (AC8.1-5):**

- **`http_level_refresh_none_no_emission_at_23h_seshcookie_rs_ac8_1`:** Layer with `refresh_after(None)`, `max_age(24h)`. Cookie issued at T, clock at T+23h. Read-only handler. Response has zero `Set-Cookie` headers.
- **`http_level_refresh_1h_within_window_no_emission_seshcookie_rs_ac8_2`:** Layer with `refresh_after(Some(1h))`. Cookie issued at T, clock at T+30min. Read-only handler. Response has zero `Set-Cookie` headers.
- **`http_level_refresh_1h_exceeded_emits_bumped_issued_at_seshcookie_rs_ac8_3`:** Layer with `refresh_after(Some(1h))`, `max_age(24h)`. Cookie at T, clock at T+2h. Read-only handler. Response has exactly one `Set-Cookie`. Decoded emitted cookie has `issued_at == T+2h` and same payload.
- **`http_level_refresh_plus_rotation_one_emission_seshcookie_rs_ac8_4`:** Layer with `SessionKeys::new(P).with_fallback(O)` and `refresh_after(Some(1h))`. Cookie sealed under `O` at T, clock at T+2h. Read-only handler. Response has exactly one `Set-Cookie`. Decoded emitted cookie has `issued_at == T+2h` (bumped) AND decrypts under `P` alone (rotated to primary).
- **`http_level_25h_old_rejected_not_refreshed_seshcookie_rs_ac8_5`:** Layer with `refresh_after(Some(1h))`, `max_age(24h)`. Cookie at T, clock at T+25h. Handler observes `None`. Response emits a cookie-delete (not a refresh-rewrite).

Follow project testing patterns. The injectable clock (needed for AC2 and AC8 tests) is a crate-internal detail — add it now.

**Clock injection mechanism:**

The AC2 and AC8 tests need deterministic control over the `now` value that `SessionService::call` reads. Two design options:

**Option A (chosen, used in this plan):** Add an `Arc<dyn Fn() -> SystemTime + Send + Sync>` field to `struct Inner` that defaults to `SystemTime::now`. Production code always reads `(layer.now)()`, paying a single pointer-chase per request. Benefits: no feature-flag proliferation, no two-ways-to-build test-vs-prod divergence, tests can swap clocks without touching production code paths.

**Option B (rejected):** Feature-gate the field behind `#[cfg(any(test, feature = "test-clock"))]` so production builds call `SystemTime::now()` inline. Avoids the indirection in production but doubles the code path (one read call to maintain in test and prod).

**Decision:** Option A is chosen. The per-request cost is negligible compared to the crypto operations (one pointer chase vs ~microseconds of ChaCha20-Poly1305), and test ergonomics outweigh micro-optimization. This is the same trade-off the `tower-cookies` and `axum-login` crates make for similar test-hook needs. The plan documents this choice here so future readers understand the `Inner` field list includes one test-shape-driven entry deliberately.

Add to `src/layer.rs` inside `struct Inner`:

```rust
struct Inner {
    keys: Arc<[DerivedKey]>,
    config: Arc<SessionConfig>,
    rng: Arc<SystemRandom>,
    /// Injectable clock. Defaults to `SystemTime::now`; swapped in tests via
    /// `SessionLayer::with_clock`. Exists unconditionally so test and production
    /// code paths are identical — see Phase 3 plan, "Clock injection mechanism".
    now: Arc<dyn Fn() -> SystemTime + Send + Sync>,
}
```

Default `now` in `SessionLayer::new`: `Arc::new(SystemTime::now)`.

Test-only builder on `SessionLayer`:

```rust
#[cfg(test)]
impl<T> SessionLayer<T> {
    pub(crate) fn with_clock(
        mut self,
        now: impl Fn() -> SystemTime + Send + Sync + 'static,
    ) -> Self {
        // Arc<Inner> is immutable — reconstruct a fresh Inner with the swapped clock.
        let old = &*self.inner;
        self.inner = Arc::new(Inner {
            keys: Arc::clone(&old.keys),
            config: Arc::clone(&old.config),
            rng: Arc::clone(&old.rng),
            now: Arc::new(now),
        });
        self
    }
}
```

And in `SessionService::call`, replace `let now = SystemTime::now();` with `let now = (layer.now)();`.

**Verification:**

```bash
cargo build
cargo build --features tracing
cargo test --lib
cargo test --doc
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Expected: all tests pass on both single- and multi-threaded tokio runtimes; clippy clean; fmt clean.

For a rough coverage sanity check:

```bash
cargo llvm-cov --lib
```

Expected: layer.rs line coverage well above 90% (pre-Phase-5 threshold; Phase 5 enforces ≥ 95%).

**Commit:** `test: add Tower-level integration tests covering decision table, rotation, and sliding refresh`
<!-- END_TASK_4 -->
<!-- END_SUBCOMPONENT_C -->

---

## Phase 3 completion checklist

- [ ] `cargo build` and `cargo build --features tracing` both succeed.
- [ ] `cargo test --lib` — all unit and integration tests pass, including every row of the rewrite decision table at HTTP level.
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` — clean.
- [ ] `cargo fmt --check` — clean.
- [ ] Every AC identifier in the coverage header appears in at least one test name or doc comment (grep `seshcookie-rs.AC` under `src/layer.rs`).
- [ ] `Set-Cookie` emission always uses `HeaderMap::append`, never `insert`. (Grep for `SET_COOKIE` in src/layer.rs, confirm only `append` calls.)
- [ ] No `tokio::spawn` or background tasks — all middleware work happens in the per-request future.
- [ ] `SessionLayer::new` primes the RNG via a one-byte `fill` at construction time; no request-path call blocks on OS RNG init.
- [ ] The emitted cookie on a normal set has no `Max-Age` and no `Expires` attribute.
- [ ] The emitted cookie-delete has empty value, `Max-Age=0`, a past `Expires`, and the same `Path` / `Domain` as a regular set.
- [ ] Two `SessionLayer<T1>` and `SessionLayer<T2>` with distinct types and distinct cookie names coexist on the same service stack without interference — confirmed by the integration test suite.

When all boxes check, Phase 3 is done and Phase 4 can begin.
