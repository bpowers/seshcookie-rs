# seshcookie-rs Phase 5: Documentation, CI, and crates.io publication readiness

**Goal:** Ship the library. Expand README.md to match the design's documentation scope, add doc examples to every public item, finalize Cargo.toml metadata, create `.github/workflows/ci.yml` with a stable + MSRV matrix, create `deny.toml` with the license allowlist and advisory gates, and verify `cargo publish --dry-run` exits 0 with `cargo llvm-cov --fail-under-lines 95` green.

**Architecture (changes this phase):**

- `README.md` — expanded from a 9-line stub to the complete quick-start + rotation walkthrough + config reference + sliding-refresh example + threat-model note + comparison table (`biscotti` / `tower-sessions` / this crate). Rendered both on crates.io and as the crate-level rustdoc via the already-present `#![doc = include_str!("../README.md")]`.
- `src/lib.rs` — add `#![cfg_attr(docsrs, feature(doc_auto_cfg))]` so the `tracing`-feature-gated items render with a visible "Available on crate feature `tracing`" annotation on docs.rs. Add per-module top-level `//!` doc comments (one to three paragraphs each) at the top of `error.rs`, `keys.rs`, `aead.rs`, `envelope.rs`, `codec.rs`, `state.rs`, `config.rs`, `layer.rs`, `extract.rs`.
- Every public item — doc comment with at least one doc example that compiles under `cargo test --doc`. The item inventory (from the investigator): `BuildError`, `SessionRejection`, `SameSite` (re-export), `SessionKeys` + 3 methods, `SessionConfig` + `Default` + 9 setters + 8 getters, `SessionLayer<T>` + `new`, `SessionService<S, T>` (type-level only), `Session<T>` + 5 async methods + `Clone` + `Debug`.
- `Cargo.toml` — keyword list changed to the design's `["session", "cookie", "axum", "tower", "encryption"]` (currently `["session", "cookie", "encryption", "http", "middleware"]`); add `categories` entry `"authentication"` alongside the existing two; add `repository`, `homepage`, `documentation` URLs; add `[package.metadata.docs.rs]` block.
- `.github/workflows/ci.yml` — multi-job workflow: fmt (stable), clippy + test (stable + 1.95 matrix with caching), coverage (stable, `--fail-under-lines 95`), deny (stable), MSRV verification via `cargo hack check --rust-version`.
- `deny.toml` — `[graph]` + `[advisories]` + `[licenses]` + `[bans]` + `[sources]` sections per `cargo-deny` 0.19 format.

**Tech Stack (this phase uses):** `cargo` stable tooling, `cargo-llvm-cov 0.8+` for coverage, `cargo-deny 0.19+` for license and advisory gates, `cargo-hack` for MSRV verification, GitHub Actions (`dtolnay/rust-toolchain@master`, `Swatinem/rust-cache@v2`, `taiki-e/install-action`).

**Scope:** Phase 5 of 5 — the publication phase.

**Codebase verified:** 2026-04-24. Start-of-phase expectation: Phases 1-4 are complete. `Cargo.toml` has package metadata (name, version, edition, rust-version, authors, description, license, readme, keywords, categories) set by the scaffold — Phase 5 adds URLs and tunes the keywords list. No `.github/`, `deny.toml`, or `rust-toolchain.toml` exist. README.md is a 9-line stub. Public API surface is: `BuildError`, `SessionRejection`, `SessionKeys`, `SessionConfig`, `SameSite`, `SessionLayer<T>`, `SessionService<S, T>`, `Session<T>`.

**Prerequisites flagged:** No GitHub remote is configured (`git remote -v` returns empty). The GitHub repository at `https://github.com/bpowers/seshcookie-rs` should exist before the final `cargo publish` (not the `--dry-run`) so the `repository` URL in `Cargo.toml` resolves. `--dry-run` itself does not check URL liveness.

---

## Acceptance Criteria Coverage

This phase implements and tests:

### seshcookie-rs.AC10: Crates.io publication readiness
- **seshcookie-rs.AC10.1 Success:** `cargo publish --dry-run` exits 0.
- **seshcookie-rs.AC10.2 Success:** `cargo doc --no-deps` produces documentation for every public item with zero warnings.
- **seshcookie-rs.AC10.3 Success:** `cargo test --all-features` passes on stable and MSRV 1.95.
- **seshcookie-rs.AC10.4 Success:** `cargo clippy --all-targets --all-features -- -D warnings` passes.
- **seshcookie-rs.AC10.5 Success:** `cargo test --doc` compiles and runs every public-API doc example.
- **seshcookie-rs.AC10.6 Success:** `cargo llvm-cov --fail-under-lines 95` passes.
- **seshcookie-rs.AC10.7 Success:** `cargo deny check` passes.

---

<!-- START_TASK_1 -->
### Task 1: Finalize Cargo.toml metadata and add docs.rs config

**Verifies:** seshcookie-rs.AC10.1 (partial — final check in Task 5)

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/Cargo.toml`
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs` — add the `docsrs` feature-gate attribute.

**Implementation:**

Apply these edits to the `[package]` section of `Cargo.toml`:

1. Replace the existing `keywords` line with the design-plan-specified list:
   ```toml
   keywords = ["session", "cookie", "axum", "tower", "encryption"]
   ```
   (crates.io limits to 5 keywords. The design choice deliberately includes framework names — `axum` and `tower` — for discoverability, at the cost of `http` and `middleware`.)

2. Extend `categories` from `["web-programming", "cryptography"]` to include `"authentication"`:
   ```toml
   categories = ["web-programming", "cryptography", "authentication"]
   ```

3. Add URL fields:
   ```toml
   repository = "https://github.com/bpowers/seshcookie-rs"
   homepage = "https://github.com/bpowers/seshcookie-rs"
   documentation = "https://docs.rs/seshcookie"
   ```
   Note: The repository does not yet exist on GitHub (no `origin` remote configured). `cargo publish --dry-run` does not check URL liveness — it only validates the URL syntax. The GitHub repo must be created before the real `cargo publish` runs. This plan flags the repo-creation step as a prerequisite; it is not strictly part of Phase 5's executable code.

4. Append a `[package.metadata.docs.rs]` block at the end of the file:
   ```toml
   [package.metadata.docs.rs]
   all-features = true
   rustdoc-args = ["--cfg", "docsrs"]
   ```
   This tells docs.rs to build with all features on and to set the `docsrs` cfg flag, which the source code will use to annotate feature-gated items with "Available on crate feature `tracing`".

In `src/lib.rs`, prepend (before the existing `#![doc = include_str!("../README.md")]`) the `docsrs` feature-gate attribute:

```rust
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![doc = include_str!("../README.md")]
```

`doc_auto_cfg` is a nightly feature, but docs.rs builds on nightly and will pick it up automatically when compiling with `--cfg docsrs`. It causes rustdoc to automatically annotate any `#[cfg(feature = "X")]` item with "Available on crate feature X". Under normal stable `cargo doc` builds (where `docsrs` is not set), the attribute is a no-op.

**Verifies: None** for operational steps; `seshcookie-rs.AC10.1` progresses here (will be fully checked in Task 5 when `cargo publish --dry-run` runs).

**Verification:**

```bash
cargo build
cargo doc --no-deps 2>&1 | tee /tmp/doc-warnings.log
```

Expected: no build errors. `cargo doc` produces warnings only for items that still lack docs (those get filled in by Tasks 2 and 3). The `/tmp/doc-warnings.log` file serves as a checklist for the remaining tasks.

```bash
cargo metadata --no-deps --format-version 1 | python3 -c "
import json, sys
m = json.load(sys.stdin)
pkg = m['packages'][0]
print('keywords:', pkg.get('keywords'))
print('categories:', pkg.get('categories'))
print('repository:', pkg.get('repository'))
print('documentation:', pkg.get('documentation'))
"
```

Expected: shows the updated keywords, categories, repository, and documentation URL.

**Commit:** `chore: finalize Cargo.toml metadata and enable docs.rs auto-cfg`
<!-- END_TASK_1 -->

<!-- START_SUBCOMPONENT_A (tasks 2) -->
<!-- START_TASK_2 -->
### Task 2: Expand README.md

**Verifies:** seshcookie-rs.AC10.2 (README → crate-level rustdoc), seshcookie-rs.AC10.5 (doc-test portion — the README's code blocks run under `cargo test --doc` because of `#![doc = include_str!("../README.md")]`)

**Files:**
- Rewrite: `/home/bpowers/src/seshcookie-rs/README.md`

**Implementation:**

Completely replace the 9-line stub with the structured README below. Every fenced Rust code block must compile under `cargo test --doc` — prefer runnable examples over `ignore` ones. When an example needs a tokio runtime, use the `no_run` attribute (compiles but isn't executed) so we don't need a runtime harness inside doc-tests.

Structure:

1. Title
2. Badge row (crates.io, docs.rs, CI, license, MSRV)
3. One-paragraph summary
4. Install / quickstart
5. Rotation walkthrough (primary + fallback, shift primary, drop fallback)
6. Configuration reference (table)
7. Sliding refresh example
8. Threat model summary
9. Comparison with `biscotti` and `tower-sessions`
10. MSRV and license

Full README.md content:

```markdown
# seshcookie

[![crates.io](https://img.shields.io/crates/v/seshcookie)](https://crates.io/crates/seshcookie)
[![docs.rs](https://img.shields.io/docsrs/seshcookie)](https://docs.rs/seshcookie)
[![CI](https://github.com/bpowers/seshcookie-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/bpowers/seshcookie-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/crates/l/seshcookie)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-informational)](https://crates.io/crates/seshcookie)

Stateless, encrypted, typed session cookies for Axum + Tower applications.

`seshcookie` stores the entire session payload inside a single authenticated cookie — no
database, no Redis, no shared state. A user-supplied secret is stretched to a
ChaCha20-Poly1305 key via HKDF-SHA256, and the sealed cookie includes an authenticated
`issued_at` timestamp so server-side expiry cannot be forged or extended by the client.
Multi-key rotation is built in: deploy a new primary key alongside the old one as a
fallback, and active sessions migrate to the new key automatically on their next request.

## Install

```toml
[dependencies]
seshcookie = "0.1"
axum       = "0.8"
serde      = { version = "1", features = ["derive"] }
tokio      = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Quickstart

```rust,no_run
use axum::{routing::{get, post}, Router};
use seshcookie::{Session, SessionConfig, SessionKeys, SessionLayer};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
struct User { id: u64, name: String }

async fn whoami(session: Option<Session<User>>) -> String {
    match session {
        Some(s) => s.get().await.map(|u| u.name).unwrap_or_else(|| "anon".into()),
        None => "no session layer".into(),
    }
}

async fn login(session: Session<User>) {
    session.insert(User { id: 1, name: "alice".into() }).await;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secret = std::env::var("SESSION_SECRET").expect("SESSION_SECRET must be at least 16 bytes");
    let keys = SessionKeys::new(secret.as_bytes())?;
    let layer = SessionLayer::<User>::new(keys, SessionConfig::default())?;

    let app = Router::new()
        .route("/whoami", get(whoami))
        .route("/login", post(login))
        .layer(layer);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

## Key rotation

Rotate a key without invalidating active sessions by listing the new key as primary and
the old as a fallback. Active sessions decrypt under the fallback and silently re-encrypt
under the primary on their next request — within one `max_age` window, every active
session has migrated.

```rust
# use seshcookie::SessionKeys;
# fn ex() -> Result<(), seshcookie::BuildError> {
let new_key = std::env::var("SESSION_KEY_V2").unwrap();
let old_key = std::env::var("SESSION_KEY_V1").unwrap();

let keys = SessionKeys::new(new_key.as_bytes())?
    .with_fallback(old_key.as_bytes())?;
# Ok(()) }
```

For multiple generations of fallbacks:

```rust
# use seshcookie::SessionKeys;
# fn ex() -> Result<(), seshcookie::BuildError> {
# let primary = [0u8; 32];
# let older_1 = [1u8; 32];
# let older_2 = [2u8; 32];
let keys = SessionKeys::new(&primary)?
    .with_fallbacks([&older_1[..], &older_2[..]])?;
# Ok(()) }
```

Rotation schedule:
1. Deploy with `new` as primary and `old` as fallback.
2. Wait for one `max_age` to pass (default 24h) — all active sessions auto-migrate.
3. Deploy with only `new` as primary; drop `old` entirely.

The authenticated `issued_at` inside each cookie is preserved across rotation: migrating
to a new encryption key does not reset the session's age or extend its lifetime.

## Configuration reference

| Setter | Default | Purpose |
|---|---|---|
| `cookie_name(name)` | `"session"` | Cookie name. Distinct layers need distinct names. |
| `path(path)` | `"/"` | `Path` attribute on the emitted cookie. |
| `domain(host)` / `no_domain()` | host-scoped | `Domain` attribute, or omit for host-scoped. |
| `max_age(d)` | 24h | Server-side session lifetime. `issued_at + max_age < now` means expired. |
| `secure(bool)` | `true` | `Secure` attribute. Set `false` only for local HTTP development. |
| `http_only(bool)` | `true` | `HttpOnly` attribute. Prevents JS access to the cookie. |
| `same_site(SameSite)` | `Lax` | `SameSite` attribute. Use `Strict` for CSRF-sensitive flows. |
| `refresh_after(Option<Duration>)` | `None` | Opt-in sliding refresh threshold (see below). |

## Sliding refresh

By default sessions do not extend their lifetime. Enable sliding refresh to re-issue the
cookie with a fresh `issued_at` after a configurable threshold, keeping active users
logged in while letting idle sessions expire:

```rust
use seshcookie::SessionConfig;
use std::time::Duration;

let config = SessionConfig::default()
    .max_age(Duration::from_secs(24 * 60 * 60))
    .refresh_after(Some(Duration::from_secs(60 * 60))); // refresh after 1 hour of activity
```

With `refresh_after(Some(1h))` and `max_age(24h)`, a request received two hours after
the session was issued produces a `Set-Cookie` with `issued_at = now` and the same
payload — the session's effective expiry is pushed back by the fresh `issued_at`. A
request 25 hours after issue is rejected as expired even with sliding refresh enabled
(past-max-age takes precedence).

## Threat model

**Protected against:**

- **Cookie confidentiality.** Captured cookies cannot be read without the encryption key.
- **Cookie integrity.** Any tampering fails AEAD authentication; the server treats the cookie as absent.
- **Session-lifetime forgery.** `issued_at` is authenticated — a client cannot backdate or extend their own session.
- **Format-version downgrade.** The format version byte lives inside the AEAD plaintext; a future `v2` server cannot be tricked into `v1` parsing by byte-level replay.

**Not protected against (consumer responsibilities):**

- **XSS cookie exfiltration.** `HttpOnly` mitigates, but seshcookie cannot prevent XSS in the application itself.
- **Replay of a stolen valid cookie within `max_age`.** Any valid cookie is honored. Consumers requiring revocation should add a generation-counter field to their typed payload and verify it against a server-side value in their auth middleware.
- **CSRF.** `SameSite=Lax` default mitigates naive CSRF. Use `SameSite=Strict` or layer CSRF tokens for stronger protection.
- **Oversize payloads.** Browsers cap cookies at ~4 KB. seshcookie does not split payloads. Keep session payloads compact (IDs and claims, not full profiles).

## Notes on the session payload type `T`

The response path suppresses no-op cookie rewrites by SHA-256-comparing the candidate serialized payload against the one decrypted from the incoming cookie. For this comparison to work reliably, `serde_json` must produce byte-identical output for equal values of `T` on every serialization.

- **Standard types work fine:** structs (derived `Serialize`), `Vec`, `Option`, nested enums, primitives, `String`, `BTreeMap`, `BTreeSet`, `[T; N]`.
- **Avoid `HashMap` / `HashSet`** inside `T`. Their iteration order is non-deterministic across process restarts, which can cause the hash-compare to miss and produce spurious `Set-Cookie` emissions on otherwise-read-only handlers. Use `BTreeMap` / `BTreeSet` for key-value or set fields in session payloads.
- **Float fields** may round-trip differently under some `serde_json` flags; prefer integer or string representations of money, time, or similar precise values.

## Comparison with related crates

| Crate | Model | Crypto | Types | Rotation | Sliding refresh |
|---|---|---|---|---|---|
| `seshcookie` | Stateless (payload in cookie) | ChaCha20-Poly1305 via `ring` | Generic over `T` | Built-in, auto-migrate | Opt-in (`refresh_after`) |
| `biscotti` | Cookie-level crypto primitives (no session layer) | AES-GCM via `cookie::PrivateJar` | Untyped | Manual via key list | Not applicable |
| `tower-sessions` | Session-ID in cookie + pluggable backing store | N/A (ID only) | Untyped map | Implicit via new ID | Backing-store policy |

Pick `seshcookie` for stateless, strongly-typed sessions with zero server-side storage.
Pick `biscotti` for cookie-level crypto without a session abstraction. Pick
`tower-sessions` for stateful sessions with server-side storage.

## MSRV

`1.95` (edition 2024).

## License

MIT. See [LICENSE](LICENSE).
```

**Engineer notes:**

- Do not use emoji anywhere in the README (project rule from `CLAUDE.md`).
- The `rust,no_run` attribute marks code blocks as "compile but don't execute" — needed for the `#[tokio::main]` example because `cargo test --doc` doesn't spin up a TCP listener. Other Rust blocks that don't require a runtime should be fully runnable.
- Intra-doc links to crate items (e.g., `[SessionKeys]`) will work in rustdoc but render as literal text on crates.io. For the README, prefer explicit prose over intra-doc link shorthand.
- The duplicate H1 (`# seshcookie` here vs the rustdoc-generated crate title) is acceptable — it's the standard pattern for `include_str!` of a README and the rustdoc community has accepted the minor cosmetic duplication.

**Verifies:** seshcookie-rs.AC10.2 (README content renders as crate-level docs), seshcookie-rs.AC10.5 (README code blocks compile under `cargo test --doc`).

**Verification:**

```bash
cargo doc --no-deps
cargo test --doc
cargo clippy --all-targets --all-features -- -D warnings
```

Expected: `cargo doc` succeeds with no warnings about missing crate-level docs; all README code blocks compile and (where executable) pass; clippy clean.

```bash
grep -nE '[^[:ascii:]]|[\x{1F000}-\x{1FFFF}]' README.md || echo "no emoji or non-ASCII"
```

Expected: `no emoji or non-ASCII` (or an empty grep, depending on shell flavor).

**Commit:** `docs: expand README with quickstart, rotation walkthrough, config, threat model, and comparison`
<!-- END_TASK_2 -->
<!-- END_SUBCOMPONENT_A -->

<!-- START_SUBCOMPONENT_B (tasks 3) -->
<!-- START_TASK_3 -->
### Task 3: Per-module doc comments and per-public-item doc examples

**Verifies:** seshcookie-rs.AC10.2, seshcookie-rs.AC10.5

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/src/{error,keys,aead,envelope,codec,state,config,layer,extract}.rs` — each file gains a module-level `//!` doc comment at the very top.
- Augment existing public-item doc comments to each include at least one doc example.

**Implementation:**

**Step 1 — module-level `//!` docs.** Every source file under `src/` (except `lib.rs`, which already pulls from README) gets a top-of-file `//!` doc block describing its purpose and any invariants. These appear as the module page on docs.rs.

Examples:

`src/error.rs`:
```rust
//! Public error types.
//!
//! [`BuildError`] signals misuse at construction time — an empty or too-short secret.
//! It is returned from [`crate::SessionKeys::new`] and related constructors. It is never
//! produced during request handling.
//!
//! [`SessionRejection`] signals an Axum extractor failure — specifically, that a
//! handler asked for a [`crate::Session<T>`] but no matching [`crate::SessionLayer<T>`]
//! was mounted. It maps to HTTP 500 via the `IntoResponse` impl.
```

`src/keys.rs`:
```rust
//! User secret validation and HKDF-SHA256 derivation.
//!
//! [`SessionKeys`] holds an ordered list of user-supplied secrets: one primary plus
//! zero or more fallbacks. Secrets are validated for length at construction time;
//! derivation into [`crate::aead::DerivedKey`] happens at [`crate::SessionLayer::new`]
//! so the request path never runs HKDF.
```

`src/aead.rs`:
```rust
//! ChaCha20-Poly1305 AEAD via [`ring::aead::LessSafeKey`].
//!
//! This module exposes three crate-internal primitives: [`DerivedKey::derive`]
//! (HKDF-SHA256 domain-separated by version and AEAD choice), `seal` (ChaCha20-Poly1305
//! with a fresh 12-byte nonce), and `try_decrypt` (rotation-aware decrypt against an
//! ordered key list).
//!
//! Nonces are drawn from a [`ring::rand::SystemRandom`] constructed once at
//! [`crate::SessionLayer::new`] time and primed with a one-byte `fill` so the OS RNG
//! is initialized before the first request arrives.
```

`src/envelope.rs`:
```rust
//! Layer-1 plaintext codec: `version || issued_at || payload_json`.
//!
//! The format version byte and the `issued_at` timestamp live inside the AEAD-authenticated
//! plaintext so they cannot be tampered with or forged by the client. An attacker cannot
//! extend their own session by editing `Max-Age` bytes, and a future v2 server cannot be
//! tricked into v1 parsing by replaying old bytes.
```

`src/codec.rs`:
```rust
//! Cookie-value codec composing envelope + AEAD + base64url-no-pad.
//!
//! `encode_cookie` seals a layer-1 plaintext and base64-encodes the result; `decode_cookie`
//! reverses it and tries the ordered key list until one authenticates. Both are used
//! crate-internally by [`crate::SessionLayer`]'s request/response paths.
```

`src/state.rs`:
```rust
//! Per-request session state and the pure decision function used on the response path.
//!
//! [`SessionState<T>`] holds the typed payload, an `issued_at` timestamp, the SHA-256 of
//! the layer-1 plaintext observed on entry, the zero-based index of the decrypt key that
//! succeeded (or `None` if no cookie), and mutation bookkeeping. The response path calls
//! `should_rewrite` to decide whether to emit a fresh cookie, emit a cookie-delete, or
//! skip — with full support for rotation migration and opt-in sliding refresh.
```

`src/config.rs`: already has a module-level doc block per Phase 3's plan; leave as-is or polish.

`src/layer.rs`:
```rust
//! Tower [`Layer`] and [`Service`] wiring. Framework-agnostic at this layer — the
//! Axum-specific extractor lives in [`crate::extract`] (`src/extract.rs`).
//!
//! [`SessionLayer<T>`] wraps the per-layer policy (derived keys, config, RNG) and
//! produces a [`SessionService<S, T>`] for any inner service `S`. The service's
//! request path parses the configured `Cookie` header, decrypts and deserializes the
//! payload, inserts `Arc<tokio::sync::Mutex<SessionState<T>>>` into the request
//! extensions, and delegates to the inner service. The response path runs
//! [`crate::state::should_rewrite`] and emits at most one `Set-Cookie` header.
//!
//! [`Layer`]: tower::Layer
//! [`Service`]: tower::Service
```

`src/extract.rs`: already has a module-level doc block per Phase 4's plan; extend with intra-doc links to `SessionLayer` and `SessionRejection`.

**Step 2 — per-public-item doc examples.**

Phase 4's plan already supplies doc examples for `Session<T>` methods and for `SessionRejection`. Phase 2's plan specifies constants and internal helpers (no public API). Phase 3's plan supplies a doc example for `SessionConfig` and notes the setters need doc examples. Phase 5 fills in the remaining gaps:

**`BuildError`:**

```rust
/// Errors returned when constructing [`crate::SessionKeys`] or [`crate::SessionLayer`].
///
/// ```
/// use seshcookie::{BuildError, SessionKeys};
///
/// let err = SessionKeys::new(&[]).unwrap_err();
/// assert_eq!(err, BuildError::EmptyKey);
///
/// let err = SessionKeys::new(&[0u8; 8]).unwrap_err();
/// assert_eq!(err, BuildError::ShortKey { len: 8 });
/// ```
```

**`SessionKeys::new`:**

```rust
/// Construct a new key list from a single primary secret.
///
/// The secret must be at least 16 bytes of uniformly-random keying material. This
/// crate does not apply a password-hashing KDF — supplying a low-entropy string as
/// the secret makes offline attacks trivial.
///
/// # Errors
///
/// Returns [`BuildError::EmptyKey`] if `primary.is_empty()`, or
/// [`BuildError::ShortKey { len }`] if `primary.len() < 16`.
///
/// # Example
///
/// ```
/// use seshcookie::SessionKeys;
///
/// let keys = SessionKeys::new(b"0123456789abcdef0123456789abcdef")?;
/// # Ok::<(), seshcookie::BuildError>(())
/// ```
```

**`SessionKeys::with_fallback`:**

```rust
/// Append a single fallback secret for rotation.
///
/// ```
/// use seshcookie::SessionKeys;
///
/// let keys = SessionKeys::new(b"new-key-0123456789abcdef0123456789")?
///     .with_fallback(b"old-key-0123456789abcdef0123456789")?;
/// # Ok::<(), seshcookie::BuildError>(())
/// ```
```

**`SessionKeys::with_fallbacks`:**

```rust
/// Append multiple fallback secrets. Each must satisfy the 16-byte minimum.
///
/// ```
/// use seshcookie::SessionKeys;
///
/// let keys = SessionKeys::new(b"v3-0123456789abcdef0123456789abc")?
///     .with_fallbacks([
///         &b"v2-0123456789abcdef0123456789abc"[..],
///         &b"v1-0123456789abcdef0123456789abc"[..],
///     ])?;
/// # Ok::<(), seshcookie::BuildError>(())
/// ```
```

**`SessionConfig`:** has a struct-level doc example from Phase 3; keep it. Add compact one-liner examples to each setter:

```rust
/// Set the cookie name. Default: `"session"`.
///
/// ```
/// # use seshcookie::SessionConfig;
/// let c = SessionConfig::default().cookie_name("my_session");
/// assert_eq!(c.cookie_name_ref(), "my_session");
/// ```
pub fn cookie_name(mut self, name: impl Into<String>) -> Self { ... }
```

Each of the 9 setters gets a similarly-shaped example using its `_ref` getter for the assertion. Setters that take `Option<_>` (`refresh_after`) check `is_none()`/`is_some()`.

**`SessionLayer::new`:**

```rust
/// Construct a new layer. Derives each key in `keys` via HKDF-SHA256 and primes the
/// OS RNG so the request path never blocks on initialization.
///
/// # Errors
///
/// Currently infallible beyond the per-key validation already performed in
/// [`SessionKeys::new`]. The `Result` return type is retained for forward
/// compatibility.
///
/// # Example
///
/// ```
/// use seshcookie::{SessionConfig, SessionKeys, SessionLayer};
///
/// # #[derive(serde::Serialize, serde::Deserialize)]
/// # struct MySession { user_id: u64 }
/// let keys = SessionKeys::new(b"0123456789abcdef0123456789abcdef")?;
/// let layer = SessionLayer::<MySession>::new(keys, SessionConfig::default())?;
/// # Ok::<(), seshcookie::BuildError>(())
/// ```
```

**`SessionService<S, T>`:** type-level doc comment only — no public constructor. Phase 3's plan already handles this; refine the wording in Phase 5 if needed.

**`SessionRejection`:** already has a doc example from Phase 4.

**`Session<T>`:** methods already have doc examples from Phase 4.

**`SameSite`:**

Re-exports benefit from a short note at the `pub use` site:

```rust
/// Re-export of [`cookie::SameSite`]. Stored by [`SessionConfig`] and reflected in the
/// emitted `SameSite` cookie attribute.
///
/// ```
/// use seshcookie::{SameSite, SessionConfig};
///
/// let c = SessionConfig::default().same_site(SameSite::Strict);
/// assert_eq!(c.same_site_ref(), SameSite::Strict);
/// ```
pub use cookie::SameSite;
```

**Engineer notes:**

- Every doc example that needs a `SessionKeys` uses a 32-byte ASCII string as the secret; these are readable and pass the 16-byte minimum.
- `#` lines in doc examples hide their content from the rendered docs but are still compiled — useful for bringing types into scope or building a `Result` wrapper for `?` syntax.
- The `# Ok::<(), seshcookie::BuildError>(())` tail is how a doc example that uses `?` makes its overall block evaluate to `Result` and thereby satisfies `cargo test --doc`.

**Verifies:** seshcookie-rs.AC10.2 (zero-warning `cargo doc`), seshcookie-rs.AC10.5 (every example in `cargo test --doc`).

**Verification:**

```bash
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo test --doc --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Expected: `cargo doc` with `-D warnings` succeeds (no missing-docs warnings, no broken intra-doc links); every doc example compiles; clippy and fmt clean.

As a further sanity check:

```bash
cargo rustdoc --all-features -- -D rustdoc::missing_crate_level_docs -D rustdoc::broken_intra_doc_links
```

Expected: no errors — the crate-level docs come from README.md and intra-doc links within the source resolve.

**Commit:** `docs: add module-level docs and doc examples for every public item`
<!-- END_TASK_3 -->
<!-- END_SUBCOMPONENT_B -->

<!-- START_SUBCOMPONENT_C (tasks 4) -->
<!-- START_TASK_4 -->
### Task 4: CI workflow and cargo-deny config

**Verifies:** seshcookie-rs.AC10.3, seshcookie-rs.AC10.4, seshcookie-rs.AC10.6, seshcookie-rs.AC10.7

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/.github/workflows/ci.yml`
- Create: `/home/bpowers/src/seshcookie-rs/deny.toml`

**Implementation:**

**`.github/workflows/ci.yml`:**

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:

concurrency:
  group: ${{ github.workflow }}-${{ github.head_ref || github.run_id }}
  cancel-in-progress: true

permissions:
  contents: read

env:
  CARGO_TERM_COLOR: always
  RUSTFLAGS: "-D warnings"

jobs:
  fmt:
    name: fmt
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          components: rustfmt
      - run: cargo fmt --check

  clippy:
    name: clippy / ${{ matrix.toolchain }}
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        toolchain: [stable, "1.95"]
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: ${{ matrix.toolchain }}
          components: clippy
      - uses: Swatinem/rust-cache@v2
        with:
          shared-key: ${{ matrix.toolchain }}
      - run: cargo clippy --all-targets --all-features -- -D warnings

  test:
    name: test / ${{ matrix.toolchain }}
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        toolchain: [stable, "1.95"]
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: ${{ matrix.toolchain }}
      - uses: Swatinem/rust-cache@v2
        with:
          shared-key: ${{ matrix.toolchain }}
      - run: cargo test --all-features
      - run: cargo test --doc --all-features

  coverage:
    name: coverage
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: taiki-e/install-action@cargo-llvm-cov
      - uses: Swatinem/rust-cache@v2
      - run: cargo llvm-cov --all-features --workspace --fail-under-lines 95

  deny:
    name: deny
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: taiki-e/install-action@cargo-deny
      - run: cargo deny check

  msrv:
    name: msrv
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: taiki-e/install-action@cargo-hack
      - run: cargo hack check --rust-version --workspace --all-targets --ignore-private
```

**Notes for the engineer:**

- `fmt` runs only on stable because rustfmt's output differs across versions; it's fine to pin the formatting contract to stable.
- `dtolnay/rust-toolchain@master` with `with.toolchain: "1.95"` is the parametric-version idiom; `@1.95` as a rev is a fixed git tag and cannot be a matrix variable. **Trade-off:** `@master` is a moving ref — the action can change behavior between CI runs without any explicit project change. `dtolnay/rust-toolchain` has a small, stable surface (install a toolchain, set components) and the author's documented recommendation is to use `@master` for parametric toolchain versions. If stronger supply-chain guarantees are needed, pin to a specific commit SHA (e.g., `dtolnay/rust-toolchain@be73d7920c329f220ce78e0234b8f96b7ae60248`); a Dependabot config can auto-bump the SHA on new releases. For this plan we accept the convention; if project policy changes, swap the ref.
- `Swatinem/rust-cache@v2` with `shared-key: ${{ matrix.toolchain }}` partitions the cache by toolchain so the stable and 1.95 caches don't collide.
- `RUSTFLAGS: "-D warnings"` at the workflow env level promotes warnings to errors for all jobs, matching the clippy stance.
- `taiki-e/install-action@cargo-llvm-cov` and `@cargo-deny` install prebuilt binaries — much faster than `cargo install`.
- The `msrv` job uses `cargo hack check --rust-version` which reads `rust-version` from `Cargo.toml` and installs the right toolchain automatically. `--ignore-private` skips any workspace member with `publish = false`. Fast check without running tests.
- `concurrency` with `cancel-in-progress: true` drops superseded runs on the same branch/PR.
- `permissions: contents: read` is the current best-practice tightening; GitHub defaults to read-only tokens since February 2023 but explicit is better.

**`deny.toml`:**

```toml
# cargo-deny 0.19+ format — see embarkstudios.github.io/cargo-deny/

[graph]
all-features = true

[output]
feature-depth = 1

[advisories]
# All unpatched vulnerabilities and unmaintained deps in the RustSec DB are errors by default.
# Add per-advisory ignore entries here if an issue is known non-applicable:
# ignore = [
#   { id = "RUSTSEC-2021-0145", reason = "only affects Windows targets we don't ship" },
# ]
ignore = []

[licenses]
# Any license not in this allowlist is an error.
allow = [
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Unicode-3.0",
]
confidence-threshold = 0.8

[bans]
multiple-versions = "warn"
wildcards = "deny"

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
```

**Notes for the engineer:**

- `cargo-deny` 0.16+ removed the `vulnerability`/`unsound`/`notice`/`severity-threshold` fields under `[advisories]`; unpatched issues are always errors now. Do not add those fields — they trigger errors.
- The license allowlist is slightly broader than `CLAUDE.md`'s stated list because transitive deps in the `ring` / `http` / `tokio` constellation use `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, and `Unicode-3.0` (Unicode tables). The stated `MIT, Apache-2.0, ISC, BSD-3-Clause` from `CLAUDE.md` is a principles statement; the actual allowlist tracks the transitive requirements.
- `bans.multiple-versions = "warn"` is a conservative default: warn on duplicate deps (common for small version skew), deny is often too strict for a real dep graph.
- `sources.unknown-registry = "deny"` and `unknown-git = "deny"` lock the graph to crates.io only.

**Verifies:** seshcookie-rs.AC10.3, seshcookie-rs.AC10.4, seshcookie-rs.AC10.6, seshcookie-rs.AC10.7 (all tested by the CI jobs).

**Verification (local, before pushing):**

```bash
cargo install cargo-deny --locked || true    # may already be installed
cargo deny check

cargo install cargo-llvm-cov --locked || true
cargo llvm-cov --all-features --workspace --fail-under-lines 95

cargo install cargo-hack --locked || true
cargo hack check --rust-version --workspace --all-targets --ignore-private
```

Expected: all three pass. On the GitHub side, pushing to a fresh branch and opening a PR triggers the workflow; every job should be green.

**Commit:** `ci: add CI workflow and cargo-deny config`
<!-- END_TASK_4 -->
<!-- END_SUBCOMPONENT_C -->

<!-- START_SUBCOMPONENT_D (tasks 5) -->
<!-- START_TASK_5 -->
### Task 5: Pre-publish verification (`cargo publish --dry-run`)

**Verifies:** seshcookie-rs.AC10.1, seshcookie-rs.AC10.2, seshcookie-rs.AC10.3, seshcookie-rs.AC10.4, seshcookie-rs.AC10.5, seshcookie-rs.AC10.6, seshcookie-rs.AC10.7 (all AC10 in one gate)

**Files:** No new files. This task runs the full pre-publish verification sweep and fixes anything it catches.

**Implementation:**

Run the following commands in order. Each must succeed before the next is attempted.

```bash
# 1. Format check
cargo fmt --check

# 2. Clippy on everything
cargo clippy --all-targets --all-features -- -D warnings

# 3. All tests: lib, integration, docs
cargo test --all-features
cargo test --doc --all-features

# 4. Documentation with -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# 5. Coverage threshold
cargo llvm-cov --all-features --workspace --fail-under-lines 95

# 6. License + advisory gates
cargo deny check

# 7. MSRV verification
cargo hack check --rust-version --workspace --all-targets --ignore-private

# 8. Package tarball dry-run — the AC10.1 gate
cargo publish --dry-run --allow-dirty
```

The final `--dry-run` requires the `--allow-dirty` flag only if there are uncommitted changes; in a clean-tree CI environment, drop the flag. The command:

- Validates all `[package]` metadata fields.
- Creates the `.crate` tarball and extracts it.
- Recompiles the extracted copy to verify it builds standalone.
- Reports the list of files included. Inspect with `cargo package --list` for a preview.

Anything the dry-run flags as a hard error must be fixed before real publish. Warnings (e.g., "would fail lint in future Cargo version") should be addressed as time permits but do not block publication.

If any step fails, diagnose and fix. Common failure modes:

| Failure | Fix |
|---|---|
| `cargo publish` complains about missing `description` | Already in `Cargo.toml` — confirm it's not overwritten. |
| `cargo publish` complains about large package | `cargo package --list` to see file tree; tune `[package.exclude]` to drop `docs/`, `third_party/`, `.github/` from the published tarball. |
| `cargo doc` missing-docs warning | Add the missing doc comment. |
| `cargo test --doc` compile error in example | Fix the example. If it requires runtime, mark `no_run`. |
| `cargo llvm-cov` below 95% | Add tests for the uncovered lines (see the HTML report produced by `cargo llvm-cov --html`). |
| `cargo deny check licenses` error for a transitive license | Add the license to `deny.toml`'s `allow` list with a `# transitive dep: name/path` comment. |
| `cargo deny check advisories` error | Evaluate the advisory. If not applicable (e.g., platform-specific), add to `[advisories].ignore` with a `reason`. If applicable, bump deps. |
| `cargo hack check --rust-version` MSRV failure | Identify which dep requires a higher Rust version (the error message names it); either pin the dep back or bump seshcookie's MSRV via a design-level discussion. |

**Package size sanity:**

```bash
cargo package --list | wc -l
cargo package
ls -lh target/package/*.crate
```

Expected: under ~200 files in the package, under ~500 KB total. If the package contains `docs/`, `third_party/`, or `.github/`, add a `[package.exclude]` stanza to `Cargo.toml`:

```toml
exclude = [
    "docs/",
    "third_party/",
    ".github/",
    "deny.toml",
]
```

Note: Excluding `.github/` is conventional — crate consumers don't need the CI workflow. Excluding `docs/` removes the design and implementation plan files (Cargo.toml `readme = "README.md"` is separate and still includes the README in the published package).

**Verification:**

All eight commands above exit 0. `cargo package --list` shows a clean, minimal file tree. The `.crate` tarball is under 500 KB.

**Commit:** `chore: prepare 0.1.0 release`

No other source-code changes in this task unless verification exposes an issue; fixes are committed as they're found.

**Post-verification follow-up (not in this task, not in this plan):** The actual `cargo publish` (without `--dry-run`) requires a crates.io API token and a published GitHub repo matching the `repository` URL. Those are operator steps, not code.
<!-- END_TASK_5 -->
<!-- END_SUBCOMPONENT_D -->

---

## Phase 5 completion checklist

- [ ] `cargo fmt --check` clean.
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` clean.
- [ ] `cargo test --all-features` passes on both stable and MSRV 1.95 (run locally on the pinned toolchain; CI matrix enforces).
- [ ] `cargo test --doc --all-features` passes. Every public item has at least one doc example.
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` produces zero warnings.
- [ ] `cargo llvm-cov --all-features --workspace --fail-under-lines 95` passes.
- [ ] `cargo deny check` passes.
- [ ] `cargo hack check --rust-version --workspace --all-targets --ignore-private` passes.
- [ ] `cargo publish --dry-run` exits 0 (with `--allow-dirty` only if the working tree has uncommitted changes).
- [ ] README renders correctly on crates.io preview and as the crate-level docs on docs.rs.
- [ ] No emoji anywhere in `README.md`, source files, or commit messages.
- [ ] `deny.toml` present; license allowlist covers all transitive deps.
- [ ] `.github/workflows/ci.yml` present; pushing to a branch triggers a green CI run.
- [ ] `Cargo.toml` has `repository`, `homepage`, `documentation` URLs and the `[package.metadata.docs.rs]` block.

When all boxes check, the crate is ready for `cargo publish` (a pure operator step: `cargo login <token> && cargo publish`).
