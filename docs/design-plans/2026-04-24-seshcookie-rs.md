# seshcookie-rs Library Design

## Summary

`seshcookie` is a Rust 2024-edition library that stores session state entirely in an encrypted client-side cookie, exposed to Axum handlers through a typed extractor and to any Tower stack through a generic `Layer`. The crate wraps a user-supplied secret with HKDF-SHA256 to derive a 32-byte key, seals a layer-1 plaintext (`format_version || issued_at || JSON(T)`) with ChaCha20-Poly1305 via `ring`, and emits the sealed bytes as a base64url-encoded cookie value. `issued_at` sits inside the AEAD-authenticated plaintext, so server-side expiry cannot be forged or extended by a client.

Per-request state lives behind an `Arc<tokio::sync::Mutex<SessionState<T>>>` inserted into `http::Extensions`; the `Session<T>` extractor retrieves it via `FromRequestParts` / `OptionalFromRequestParts`. A pure `should_rewrite` decision function running in the response path decides whether to emit a `Set-Cookie`, a delete cookie, or nothing — suppressing no-op mutations via SHA-256 hash-compare of the candidate plaintext, migrating cookies encrypted under fallback keys to the primary key, applying opt-in sliding refresh, and cleaning up expired cookies. `SessionKeys` holds a primary plus ordered fallbacks for zero-downtime rotation. All five implementation phases are testable in isolation; the library publishes to crates.io at the end of Phase 5.

## Definition of Done

`seshcookie` is a new Rust crate that provides stateless, typed, encrypted session cookies as a Tower middleware plus an Axum extractor. It uses `ring` for crypto (ChaCha20-Poly1305 AEAD + HKDF-SHA256 key derivation), serializes payloads with `serde_json`, supports a key-list from day one for zero-downtime rotation (decrypt with any, encrypt with primary, auto-rewrite on next response), and enforces server-side expiry via an authenticated `issued_at`. The cookie is rewritten on the response only when: the session's serialized payload actually changed (hash-compare on plaintext suppresses no-op mutations), the session was explicitly cleared, the incoming cookie was decrypted with a non-primary rotation key, or an opt-in sliding-refresh threshold (`SessionConfig::refresh_after`) was exceeded. The crate is fully async — all `Session<T>` handle methods are `async`, request-scoped state lives in a `tokio::sync::Mutex`, and no blocking synchronization primitives are used in code this crate controls. Targets Axum 0.8 + Tokio, MSRV 1.95, edition 2024, and is ready for publication on crates.io and drop-in usable as simlin's Phase-3 session middleware per `../simlin/docs/design-plans/2026-04-05-server-rewrite.md`.

**Explicitly out of scope:** Go/JS wire-format compatibility; protobuf, prost, or build.rs codegen; Argon2id KDF; Bearer-token (non-cookie) transports; server-side session stores; cookie-splitting for payloads > 4 KB.

## Acceptance Criteria

### seshcookie-rs.AC1: Encrypt/decrypt round-trip
- **seshcookie-rs.AC1.1 Success:** A payload inserted via `session.insert(t).await` on one request is readable via `session.get().await == Some(t.clone())` on a subsequent request replaying the cookie, for any `T: Serialize + DeserializeOwned + Clone + PartialEq`.
- **seshcookie-rs.AC1.2 Success:** Round-trip preserves complex shapes: structs with nested types, `Vec<_>` fields, `Option<_>` fields, enum variants.
- **seshcookie-rs.AC1.3 Edge:** A payload serializing to 3.5 KB of JSON round-trips correctly and produces a cookie value under the 4 KB browser cap.
- **seshcookie-rs.AC1.4 Failure:** A single-byte flip anywhere in ciphertext, tag, or nonce causes AEAD authentication failure; handler sees `None`; no panic propagates.

### seshcookie-rs.AC2: Server-side expiry
- **seshcookie-rs.AC2.1 Success:** A session issued at time T is still valid at `T + max_age - 1s`.
- **seshcookie-rs.AC2.2 Failure:** The same session is rejected at `T + max_age + 1s`; handler sees `None`; response emits a cookie-delete `Set-Cookie` to clean up the browser's stale cookie.
- **seshcookie-rs.AC2.3 Edge:** `issued_at` is inside the authenticated plaintext — tampering corrupts the AEAD tag and is rejected.
- **seshcookie-rs.AC2.4 Edge:** A browser-supplied cookie with a longer-than-configured `Max-Age` attribute does not extend server-side validity.

### seshcookie-rs.AC3: Cookie rewrite discipline (no-churn)
- **seshcookie-rs.AC3.1 Success:** A read-only handler (only `session.get().await`) emits zero `Set-Cookie` headers.
- **seshcookie-rs.AC3.2 Success:** `session.insert(same_value).await` emits zero `Set-Cookie` headers (hash-compare suppression).
- **seshcookie-rs.AC3.3 Success:** `session.insert(different_value).await` emits exactly one `Set-Cookie` with the new encrypted payload.
- **seshcookie-rs.AC3.4 Success:** `session.modify(|_|()).await` (no-op closure) emits zero `Set-Cookie` headers.
- **seshcookie-rs.AC3.5 Success:** `session.clear().await` on a request with a valid cookie emits exactly one `Set-Cookie` with empty value, `Max-Age=0`, `Expires` in the past; same `Path`/`Domain` as the set.
- **seshcookie-rs.AC3.6 Edge:** `session.clear().await` on a request without a session cookie emits zero `Set-Cookie` headers.

### seshcookie-rs.AC4: Multi-key rotation
- **seshcookie-rs.AC4.1 Success:** A cookie encrypted under primary P decrypts via `SessionKeys::new(P)`; `decrypt_key_index = 0`; no rewrite.
- **seshcookie-rs.AC4.2 Success:** A cookie encrypted under old key O decrypts via `SessionKeys::new(P).with_fallback(O)`; handler sees the payload.
- **seshcookie-rs.AC4.3 Success:** The fallback-decrypt path emits exactly one `Set-Cookie` encrypted with primary P; subsequent requests decrypt at index 0.
- **seshcookie-rs.AC4.4 Success:** Rotation-triggered rewrite preserves the original `issued_at` (no session-lifetime extension).
- **seshcookie-rs.AC4.5 Failure:** A cookie under an unknown key → handler sees `None`; no panic; response emits a cookie-delete.
- **seshcookie-rs.AC4.6 Edge:** With `SessionKeys::new(P).with_fallbacks([O1, O2])`, a cookie encrypted under O2 still decrypts (order within fallbacks doesn't prevent match).

### seshcookie-rs.AC5: Axum extractor
- **seshcookie-rs.AC5.1 Success:** A handler declaring `session: Session<T>` receives a working handle when `SessionLayer<T>` is mounted.
- **seshcookie-rs.AC5.2 Success:** Two `SessionLayer<A>` and `SessionLayer<B>` with distinct `A ≠ B` and distinct cookie names coexist; each cookie is independent.
- **seshcookie-rs.AC5.3 Success:** A handler declaring `session: Option<Session<T>>` receives `None` when no matching layer is mounted.
- **seshcookie-rs.AC5.4 Failure:** A handler declaring `session: Session<T>` without a mounted `SessionLayer<T>` returns `SessionRejection::NotMounted` mapping to HTTP 500.
- **seshcookie-rs.AC5.5 Edge:** Extracting `Session<T>` twice in one handler returns handles sharing underlying state (Arc-clone semantics); mutation through one is visible in the other within the same request.

### seshcookie-rs.AC6: Silent fallback on malformed cookies
- **seshcookie-rs.AC6.1 Success:** A `Cookie` header containing a non-base64 value → handler sees `None`; request proceeds.
- **seshcookie-rs.AC6.2 Success:** A cookie value shorter than 28 bytes → `None`.
- **seshcookie-rs.AC6.3 Success:** A base64-decoding cookie that fails AEAD authentication → `None`.
- **seshcookie-rs.AC6.4 Success:** A cookie that decrypts but has `format_version ≠ 1` → `None`.
- **seshcookie-rs.AC6.5 Success:** A cookie that decrypts with valid version but contains invalid JSON for `T` → `None`.
- **seshcookie-rs.AC6.6 Edge:** A `Cookie` header with multiple cookies (`a=1; session=...; b=2`) correctly extracts the configured one.
- **seshcookie-rs.AC6.7 Edge:** A request with two `Cookie` headers (RFC 6265 permits) is handled; both are scanned.

### seshcookie-rs.AC7: Configuration and defaults
- **seshcookie-rs.AC7.1 Success:** `SessionConfig::default()` produces: `cookie_name = "session"`, `path = "/"`, `domain = None`, `max_age = 24h`, `secure = true`, `http_only = true`, `same_site = SameSite::Lax`, `refresh_after = None`.
- **seshcookie-rs.AC7.2 Success:** Each setter accepts its value and the attribute is reflected in emitted `Set-Cookie` headers; setters return `Self`.
- **seshcookie-rs.AC7.3 Failure:** `SessionLayer::new(SessionKeys::new(&[]), _)` → `BuildError::EmptyKey`.
- **seshcookie-rs.AC7.4 Failure:** `SessionLayer::new(SessionKeys::new(&[0u8; 15]), _)` → `BuildError::ShortKey { len: 15 }`.
- **seshcookie-rs.AC7.5 Edge:** `SessionLayer::new` with a 16-byte secret succeeds (minimum length).
- **seshcookie-rs.AC7.6 Edge:** Emitted `Set-Cookie` on normal set omits `Max-Age` and `Expires` (browser session-cookie semantics).

### seshcookie-rs.AC8: Sliding refresh (opt-in)
- **seshcookie-rs.AC8.1 Success:** With `refresh_after(None)` (default), a session 23h old under a 24h `max_age` reads with zero `Set-Cookie` emissions.
- **seshcookie-rs.AC8.2 Success:** With `refresh_after(Some(1h))`, a session issued 30 min ago reads without a `Set-Cookie` emission (within refresh window).
- **seshcookie-rs.AC8.3 Success:** With `refresh_after(Some(1h))` and `max_age(24h)`, a session issued 2h ago reads; response emits exactly one `Set-Cookie` with same payload but `issued_at = now`.
- **seshcookie-rs.AC8.4 Edge:** Simultaneous refresh-triggered rewrite + rotation migration → one `Set-Cookie` reflecting both: bumped `issued_at` and primary-key encryption.
- **seshcookie-rs.AC8.5 Edge:** With `refresh_after(Some(1h))`, a session 25h old under `max_age(24h)` is rejected as expired — not refreshed.

### seshcookie-rs.AC9: Concurrency and async discipline
- **seshcookie-rs.AC9.1 Success:** All `Session<T>` handle methods (`get`, `insert`, `take`, `clear`, `modify`) are `async` — verified at compile time by doc-tests that `.await` them.
- **seshcookie-rs.AC9.2 Success:** 100 concurrent requests via `tokio::join!` on a multi-threaded runtime, each with its own cookie, complete correctly without cross-request state bleed or deadlock.
- **seshcookie-rs.AC9.3 Edge:** The full test suite passes under `#[tokio::test(flavor = "multi_thread", worker_threads = 4)]`.

### seshcookie-rs.AC10: Crates.io publication readiness
- **seshcookie-rs.AC10.1 Success:** `cargo publish --dry-run` exits 0.
- **seshcookie-rs.AC10.2 Success:** `cargo doc --no-deps` produces documentation for every public item with zero warnings.
- **seshcookie-rs.AC10.3 Success:** `cargo test --all-features` passes on stable and MSRV 1.95.
- **seshcookie-rs.AC10.4 Success:** `cargo clippy --all-targets --all-features -- -D warnings` passes.
- **seshcookie-rs.AC10.5 Success:** `cargo test --doc` compiles and runs every public-API doc example.
- **seshcookie-rs.AC10.6 Success:** `cargo llvm-cov --fail-under-lines 95` passes.
- **seshcookie-rs.AC10.7 Success:** `cargo deny check` passes.

## Glossary

- **AEAD**: Authenticated Encryption with Associated Data. A symmetric primitive that produces ciphertext plus an authentication tag, detecting any tampering of either the ciphertext or optional associated data.
- **ChaCha20-Poly1305**: The AEAD cipher suite used by this crate, combining the ChaCha20 stream cipher with the Poly1305 MAC. Uses 256-bit keys, 96-bit nonces, and a 128-bit tag.
- **HKDF**: HMAC-based Key Derivation Function (RFC 5869). A two-step `extract`-then-`expand` construction that turns a caller-supplied secret into a uniformly random fixed-length key bound to a context string.
- **Argon2id**: A memory-hard password-hashing KDF. Used by the Go `seshcookie` for key stretching; this Rust port deliberately does not use it (assumes a high-entropy caller-provided secret).
- **`ring`**: Rust cryptography library offering audited implementations of AEAD primitives, HKDF, and a `SystemRandom` RNG backed by the OS. Used here as the sole crypto backend.
- **`cookie` crate**: The de-facto Rust library for parsing and building HTTP cookie headers per RFC 6265, including `SameSite`, `Path`, `Domain`, `Max-Age`, and secure-attribute handling.
- **SameSite**: An HTTP cookie attribute (`Strict`, `Lax`, `None`) controlling whether the browser sends the cookie on cross-site requests. The crate defaults to `Lax` to mitigate naive CSRF.
- **CSRF**: Cross-Site Request Forgery. An attack where a malicious site tricks the browser into issuing a request to a target site with the user's session cookies attached.
- **Tower**: Protocol-agnostic async middleware abstraction for Rust. `tower::Layer<S>` wraps an inner service `S`; `tower::Service` is the request/response trait the middleware implements.
- **Axum**: Tokio-based web framework built on Tower, using typed extractors for handler parameters. The crate targets Axum 0.8.
- **`FromRequestParts`** / **`OptionalFromRequestParts`**: Axum traits that let a type be pulled out of a request's head (extensions, headers, URI) without consuming the body. The `Optional` variant (new in axum 0.8) is how `Option<Session<T>>` gets clean ergonomics.
- **Stateless session cookie**: A session design where the full session payload is carried in the cookie itself, not referenced by a server-side ID. No shared storage, no database — at the cost of cookies bounded by the ~4 KB browser limit.
- **`issued_at`**: A UNIX timestamp embedded inside the authenticated plaintext, used with `max_age` to enforce server-side expiry independently of any client-facing `Max-Age` attribute.
- **Sliding refresh**: Opt-in behavior (`refresh_after`) that re-emits a cookie with a fresh `issued_at` once a configured threshold has elapsed, extending sessions for active users without extending idle ones.
- **Key rotation**: Deploying a new primary encryption key alongside one or more old keys as fallbacks, so previously-issued cookies continue to decrypt and auto-migrate on their next request.
- **`tower-sessions`**: Third-party crate providing session-ID-plus-backing-store sessions. Deliberately not used here — its stateful model conflicts with this crate's stateless design.
- **`tower-cookies`**: Third-party crate providing a shared cookie jar via `CookieManagerLayer`. Deliberately avoided as a dependency to keep this crate self-contained.
- **`biscotti`**: Third-party crate offering cookie-level AES-GCM crypto and rotation primitives. Referenced as an alternative for cookie-level (not session-level) needs.
- **praxis**: The Go service referenced as a reference consumer pattern for composing seshcookie with higher-level auth middleware.
- **simlin**: The target downstream Rust consumer whose Phase-3 server rewrite will mount this crate as its session middleware.

## Architecture

The library is a single crate (`seshcookie`) providing a Tower `Layer<S>` that wraps any inner HTTP service with stateless, typed session-cookie handling, plus an Axum `FromRequestParts` extractor for ergonomic handler access. All session data lives inside a single cookie — never on the server. Consumers instantiate one `SessionLayer<T>` per session type `T`, mount it in their Axum `Router`, and declare `Session<T>` (or `Option<Session<T>>`) as a handler parameter to read and mutate the session.

**Module structure** (all under `src/`):

- `lib.rs` — public re-exports and crate-level documentation
- `keys.rs` — `SessionKeys` (primary plus fallbacks), HKDF-SHA256 key derivation
- `aead.rs` — ChaCha20-Poly1305 seal/open via `ring::aead`; nonce generation via `ring::rand::SystemRandom`
- `envelope.rs` — layer-1 plaintext codec (version byte + `issued_at` + JSON payload)
- `state.rs` — `SessionState<T>`, the per-request state machine and rewrite decision engine
- `config.rs` — `SessionConfig` with builder-style setters; `SameSite` re-export from `cookie`
- `layer.rs` — `SessionLayer<T>` / `SessionService<S, T>` and their `tower::Layer` / `tower::Service` impls
- `extract.rs` — `Session<T>` handle with async methods; `FromRequestParts` and `OptionalFromRequestParts` impls
- `error.rs` — `BuildError`, `SessionRejection`

**Wire format** (inside → out):

1. Layer-1 plaintext: `format_version (u8 = 1) || issued_at (i64 LE seconds) || JSON(payload)`.
2. AEAD ciphertext: `ChaCha20-Poly1305(key = derived_key, nonce = 12 random bytes, aad = "", plaintext = layer-1) = ciphertext || 16-byte tag`.
3. Cookie value: `base64url_no_pad(nonce || ciphertext || tag)`.

`format_version` and `issued_at` both live inside the authenticated plaintext — there is no unauthenticated cookie-value prefix. An attacker cannot downgrade the format or extend the session by tampering with bytes outside the AEAD. A typical ~200-byte session payload produces a ~310-byte cookie value, well under the 4 KB per-cookie browser limit.

**Key derivation.** Each user-supplied secret is transformed once at `SessionLayer::new()` time:

```
salt = SHA-256(b"seshcookie-rs-v1-salt")[..32]             // fixed, domain separation
ikm  = <user-provided secret bytes>                         // caller-provided, ≥ 16 bytes
info = b"seshcookie-rs v1 ChaCha20-Poly1305 session"        // binds crate version + AEAD
key  = HKDF-SHA256.extract(salt, ikm).expand(info, 32)      // 32-byte ChaCha20 key
```

Empty or <16-byte secrets are rejected at construction (`BuildError::EmptyKey` / `BuildError::ShortKey`). Derived keys are cached on the layer as `Arc<[DerivedKey]>` so derivation never runs in the request path.

**Multi-key rotation.** `SessionKeys` holds a primary key plus a `Vec` of fallback keys. Decrypt tries primary first, then fallbacks in order; first AEAD-open success wins. Encrypt always uses primary. A cookie decrypted with a non-primary key sets `needs_rewrite = true` on the session state, and the response phase re-encrypts with primary so rotation completes after a single request per active user.

**Request/response flow.**

1. **Request path.** `SessionService::call` reads all `Cookie` headers, locates the configured cookie name, base64-decodes, and attempts AEAD open against each derived key. On success, the envelope is parsed; `issued_at + max_age < now()` → no session. The result (`payload`, `issued_at`, `decrypt_key_index`, `original_plaintext_hash`) populates a `SessionState<T>`, wrapped in `Arc<tokio::sync::Mutex<_>>`, and inserted into `parts.extensions`. A second `Arc` clone is retained on the service's pending future so the response phase can inspect state without relying on extensions surviving the handler's execution.
2. **Handler.** The extractor `Session<T>` pulls the `Arc<Mutex<_>>` out of `parts.extensions`. Its async methods (`get`, `insert`, `take`, `clear`, `modify`) briefly acquire the lock to read or mutate `payload`; any mutating call sets `mutated = true` speculatively.
3. **Response path.** The service computes `should_rewrite(&state, &config, now)` which returns `RewriteAction::{None, Emit { plaintext, issued_at }, Delete}`. A candidate layer-1 plaintext is built from the current `payload`; its SHA-256 is compared against the original-plaintext hash to suppress no-op rewrites. The decision table rows (below in Implementation Phase 2) cover every combination of mutation, rotation, clear, and refresh.

**Async discipline.** Every `Session<T>` method returns a `Future`. State mutexes are `tokio::sync::Mutex`. No `std::sync::Mutex`, `parking_lot::Mutex`, or other blocking primitives are used in code this crate controls. `ring::rand::SystemRandom` — whose first `fill()` call can block on OS RNG initialization — is constructed once at `SessionLayer::new()` time and shared via `Arc`; the request path sees only amortized random generation.

## Existing Patterns

**Starting state.** `src/lib.rs` currently contains only `#![doc = include_str!("../README.md")]`. `Cargo.toml` declares `seshcookie 0.1.0` with edition 2024 and rust-version 1.95 but no dependencies. `README.md` is a seven-line stub. This is a greenfield library; there are no existing Rust patterns in this repository to follow or diverge from.

**High-level shape inherited from the Go library at `third_party/seshcookie/`.** The Rust port matches the Go library's conceptual model:

- Generic over a typed session payload `T`, not a loose map.
- Middleware wraps an inner service; session data lives in request-scoped storage (Go's `context.Context`, Rust's `http::Extensions`).
- Authenticated-encryption envelope carries server-side expiry metadata (`issued_at`).
- Change detection: a no-op mutation does not trigger cookie rewrite.
- Cookie deletion emitted when a session is cleared after having been present.

**Deliberate divergences from Go.** Idiomatic Rust and the decisions captured in this design depart from Go in several places:

- `Option<T>` via a `Session<T>` wrapper, not `T: Default` with zero-value-means-empty. `None` is unambiguous.
- HKDF-SHA256 key derivation, not Argon2id. The library assumes the caller provides a high-entropy secret (not a password).
- `serde_json`, not Protocol Buffers. No `prost`, no `build.rs`.
- Multi-key rotation with auto-migration — not present in the Go library.
- Opt-in sliding refresh — not present in the Go library.
- No JS compatibility layer; no `sc1_` cookie-value prefix (format versioning is inside the authenticated plaintext instead).
- Fully async: `tokio::sync::Mutex`, async handle methods.

**Reference consumer pattern from `../praxis/service/session.go`.** Praxis composes seshcookie with a thin auth-extraction layer that reads the typed session, resolves a `User`, and adds the `User` to the request context under a separate key. A later `RequireAuth` middleware rejects requests without a resolved user. The Rust consumer (simlin) will replicate this composition, per `../simlin/docs/design-plans/2026-04-05-server-rewrite.md` §Server Structure: *"Session handling (seshcookie-rs)"* at middleware layer 3, with *"Auth extraction (reads session, resolves user, injects into request extensions)"* as a separate lower layer. seshcookie-rs provides only the first of these; auth extraction is the consumer's responsibility.

**Axum 0.8 conventions followed.**

- Request-scoped state injected via `parts.extensions.insert(X)`; extractors pull via `parts.extensions.get::<X>()`.
- Extractors implement both `FromRequestParts` (required) and `OptionalFromRequestParts` (new in axum 0.8) so `Option<Session<T>>` has clean ergonomics.
- No `#[async_trait]`; return-position `impl Trait` in trait methods (supported by MSRV 1.95).
- Typed struct extractors with method-based mutation (matching `axum-extra::PrivateCookieJar` and `axum-login::AuthSession<Backend>`), not closure-based or `Option<T>`-returning extractors.

**Intentionally not depending on:**

- `tower-cookies` — would force every consumer of seshcookie-rs to also mount `CookieManagerLayer`, invasive for a library.
- `tower-sessions` — its session-ID-plus-backing-store model doesn't match our stateless-payload-in-cookie design; the abstraction would fight us.
- `biscotti` — adjacent cookie-level crypto + rotation primitive, but uses AES-GCM via the `cookie` crate's `PrivateJar` (conflicts with our ChaCha20 choice) and is 0.4.x (pre-1.0). Worth referencing in the README as a cookie-level alternative; not a composition target.

## Implementation Phases

Five phases. Each ends with a working build and an expanded test suite — no phase defers testing to a later stage. The library is published to crates.io at the end of Phase 5.

<!-- START_PHASE_1 -->
### Phase 1: Crypto and envelope primitives

**Goal:** A pure data-transformation core that encrypts typed payloads to base64url cookie values and decrypts them back, with full rotation support and no HTTP-layer code.

**Components:**

- `src/keys.rs` — `SessionKeys` (primary + fallbacks), HKDF-SHA256 key derivation with fixed salt and version-bound info string; `BuildError::EmptyKey` / `BuildError::ShortKey` validation.
- `src/aead.rs` — ChaCha20-Poly1305 seal/open via `ring::aead::LessSafeKey`; rotation-aware `try_decrypt(keys: &[DerivedKey], ciphertext: &[u8]) -> Option<(Vec<u8>, usize)>` returning plaintext plus the `decrypt_key_index` of whichever key succeeded; nonce generation via a shared `ring::rand::SystemRandom` constructed once at layer-build time.
- `src/envelope.rs` — `encode_envelope(issued_at: SystemTime, payload_json: &[u8]) -> Vec<u8>` and `decode_envelope(bytes: &[u8]) -> Result<(SystemTime, Vec<u8>), EnvelopeError>`; format version byte = 1; `issued_at` as LE i64 seconds.
- `src/error.rs` — `BuildError` variants.
- `Cargo.toml` adds `ring`, `base64`, `serde`, `serde_json`, `thiserror`; pins `tokio` with the `sync` feature (used in Phase 2+ but pinned now for dependency stability).

**Dependencies:** None (first phase).

**Acceptance criteria covered:** `seshcookie-rs.AC1.1-4`, `seshcookie-rs.AC2.1-4` (envelope-level tests — full end-to-end coverage lands in Phase 3), `seshcookie-rs.AC4.1-2`, `seshcookie-rs.AC4.5-6`, `seshcookie-rs.AC6.1-5`, `seshcookie-rs.AC7.3-5`.

**Done when:** All crypto/envelope unit tests pass; a `proptest` property test confirms arbitrary payloads up to 3 KB round-trip through any rotation-ordered key list; a tampered-ciphertext test confirms AEAD authentication catches single-byte flips; key validation rejects empty and <16-byte secrets; 100 successive encryptions with the same key produce 100 distinct nonces; `cargo build` succeeds with a thin dep set.
<!-- END_PHASE_1 -->

<!-- START_PHASE_2 -->
### Phase 2: SessionState and rewrite decision engine

**Goal:** A pure-logic state machine holding per-request session state and deciding exactly what to emit on the response, including rotation migration, expired-cookie cleanup, and sliding refresh. No HTTP-layer code.

**Components:**

- `src/state.rs` — `SessionState<T>` struct with fields `payload: Option<T>`, `issued_at: SystemTime`, `original_plaintext_hash: Option<[u8; 32]>`, `decrypt_key_index: Option<usize>`, `mutated: bool`, `needs_rewrite: bool`.
- Pure constructor `SessionState::from_decrypt(...)` that populates the struct from Phase-1 outputs (or the "no cookie" / "expired cookie" paths that set `payload = None` and, for the expired case, `needs_rewrite = true`).
- Pure decision function `should_rewrite(state: &SessionState<T>, config: &SessionConfig, now: SystemTime) -> RewriteAction` returning `None | Emit { plaintext, issued_at } | Delete`. Encapsulates the full decision table:
  - If `payload = None` and `original_plaintext_hash.is_some()` (had cookie on entry, now absent) → `Delete`.
  - If `payload = Some(t)` and (`mutated || needs_rewrite`) and the candidate layer-1 plaintext hash differs from `original_plaintext_hash` or `needs_rewrite` is set → `Emit { plaintext, issued_at }`.
  - If `refresh_after = Some(d)` and `now - issued_at > d` and `now - issued_at < max_age` → update `issued_at = now`, set `needs_rewrite = true`, re-enter the decision.
  - Otherwise → `None`.
- `issued_at` preservation rules encoded in a helper: new session (previous `payload = None`, new `payload = Some(_)`) → `issued_at = now`; continuing session → preserve prior `issued_at` unless sliding-refresh triggers; rotation-only rewrite → preserve prior `issued_at`.
- Hash-compare helper computing SHA-256 of a candidate layer-1 plaintext (used in `should_rewrite`).

**Dependencies:** Phase 1 (envelope encoding from Phase 1 is used by `should_rewrite` to build the candidate plaintext).

**Acceptance criteria covered:** `seshcookie-rs.AC3.1-6` (decision table), `seshcookie-rs.AC4.3-4` (rotation-preserves-issued_at), `seshcookie-rs.AC8.1-5` (sliding refresh).

**Done when:** Every row of the rewrite decision table has at least one named passing test; a test confirms `insert(unchanged_value)` suppresses rewrite via hash-compare; a test confirms `modify(|_|())` emits nothing; tests confirm sliding-refresh bumps `issued_at` iff threshold is exceeded and otherwise preserves it; tests confirm rotation-only rewrite preserves `issued_at`; all of `src/state.rs` is exercised by tests.
<!-- END_PHASE_2 -->

<!-- START_PHASE_3 -->
### Phase 3: Tower Layer and Service

**Goal:** Wire phases 1 and 2 into a fully-functional Tower middleware that reads `Cookie` headers on the request path and emits `Set-Cookie` headers per the decision engine on the response path. Axum-agnostic.

**Components:**

- `src/config.rs` — `SessionConfig` with `Default` impl (cookie_name `"session"`, path `"/"`, no domain, max_age 24h, `secure: true`, `http_only: true`, `same_site: SameSite::Lax`, `refresh_after: None`) and builder-style setters returning `Self`. Re-export `cookie::SameSite`.
- `src/layer.rs` — `SessionLayer<T>` holding `Arc<[DerivedKey]>`, `Arc<SessionConfig>`, `Arc<SystemRandom>`; `SessionLayer::new(keys, config) -> Result<Self, BuildError>`. `impl<S, T> tower::Layer<S> for SessionLayer<T>` producing `SessionService<S, T>`.
- `SessionService<S, T>` implementing `tower::Service<http::Request<B>>` for inner services `S: Service<http::Request<B>, Response = http::Response<ResB>>`. On request: parse all `Cookie` header values via `cookie::Cookie::split_parse_encoded`, locate the configured name, build `SessionState<T>`, wrap in `Arc<tokio::sync::Mutex<_>>`, insert into `req.extensions_mut()`, retain a second `Arc` clone on the service's returned future. On response: apply the Phase-2 decision engine and append a `Set-Cookie` header via `http::HeaderMap::append` (never `insert`, to coexist with other cookie-setting code).
- `Set-Cookie` emission uses `cookie::CookieBuilder` reflecting `SessionConfig`. Normal set: omit `Max-Age` and `Expires` (browser session-cookie semantics). Delete: empty value, `Max-Age=0`, `Expires` in the past, matching `Path`/`Domain`.
- `Cargo.toml` adds `cookie`, `tower`, `tower-layer`, `tower-service`, `http`, optional `tracing` behind a feature.

**Dependencies:** Phase 2 (state machine).

**Acceptance criteria covered:** `seshcookie-rs.AC1.1-4` (HTTP-level round-trip), `seshcookie-rs.AC2.1-4`, `seshcookie-rs.AC3` (end-to-end), `seshcookie-rs.AC4` (HTTP-level rotation), `seshcookie-rs.AC6.6-7` (multi-cookie-header handling), `seshcookie-rs.AC7.1-2`, `seshcookie-rs.AC7.6`, `seshcookie-rs.AC8` (end-to-end sliding refresh).

**Done when:** Integration tests against a `tower::service_fn` inner service pass every row of the rewrite decision table; tests confirm emitted `Set-Cookie` reflects all `SessionConfig` attributes; cookie-delete includes `Max-Age=0` and an `Expires` in the past; multiple `Cookie` headers and multiple cookies within a header are both handled; malformed values silently fall back to `payload = None`; two instances of the layer with different `T`s and different cookie names coexist on the same service stack without interference.
<!-- END_PHASE_3 -->

<!-- START_PHASE_4 -->
### Phase 4: Axum extractor

**Goal:** Idiomatic Axum usage — handlers declare `session: Session<T>` or `session: Option<Session<T>>` and get a working handle with async methods.

**Components:**

- `src/extract.rs` — `Session<T>` struct holding `Arc<tokio::sync::Mutex<SessionState<T>>>`; async methods `get(&self) -> Option<T>` (requires `T: Clone`), `insert(&self, v: T)`, `take(&self) -> Option<T>`, `clear(&self)`, `modify<R>(&self, f: impl FnOnce(&mut Option<T>) -> R) -> R`. Each method briefly acquires the lock.
- `impl<S, T> FromRequestParts<S> for Session<T>` — pulls the `Arc<Mutex<_>>` out of `parts.extensions`; returns `SessionRejection::NotMounted` when absent.
- `impl<S, T> OptionalFromRequestParts<S> for Session<T>` — same retrieval, `Rejection = Infallible`, returns `Ok(None)` when absent.
- `src/error.rs` — `SessionRejection::NotMounted` with `impl IntoResponse` producing HTTP 500.
- `examples/axum_login.rs` — minimal demonstration of login / me / logout against an in-memory user store.
- `Cargo.toml` adds `axum-core` as a dependency and `axum` as a dev-dependency (for the example and integration tests).

**Dependencies:** Phase 3 (Tower middleware).

**Acceptance criteria covered:** `seshcookie-rs.AC5.1-5`, `seshcookie-rs.AC9.1-3`.

**Done when:** Integration tests against a minimal `axum::Router` app pass for: full login / me / logout round-trip; two `SessionLayer<T1>` and `SessionLayer<T2>` with distinct `T`s and cookie names coexisting; `Session<T>` extracted twice in one handler exhibiting Arc-clone / shared-state semantics; a handler requiring `Session<T>` without a mounted `SessionLayer<T>` returning HTTP 500 via `SessionRejection::NotMounted`; a handler using `Option<Session<T>>` returning `None` gracefully in the same scenario; 100 concurrent requests via `tokio::join!` on a multi-threaded runtime completing without cross-request state bleed or deadlock. The `examples/axum_login.rs` example compiles and runs.
<!-- END_PHASE_4 -->

<!-- START_PHASE_5 -->
### Phase 5: Documentation, CI, and crates.io publication readiness

**Goal:** The crate is publishable — documentation is complete and accurate, CI verifies coverage and MSRV, and `cargo publish --dry-run` passes.

**Components:**

- `README.md` — quick-start (minimal Axum 0.8 example); full rotation walkthrough (primary + fallback, shift primary, drop fallback); configuration reference; sliding-refresh example; brief threat-model note; "compare with biscotti / tower-sessions" section.
- `src/lib.rs` crate-level docs via `#![doc = include_str!("../README.md")]` (already scaffolded) plus expanded per-module documentation in each module's top.
- Every public item (`SessionLayer`, `SessionConfig`, `SessionKeys`, `Session`, `BuildError`, `SessionRejection`, every setter method) has a documentation comment and at least one doc example.
- `Cargo.toml` finalized metadata: `description`, `keywords` (`session`, `cookie`, `axum`, `tower`, `encryption`), `categories` (`web-programming`, `cryptography`), `repository`, `documentation`, `license = "MIT"`, `rust-version = "1.95"`, `edition = "2024"`, `readme`.
- `.github/workflows/ci.yml` — matrix over stable and MSRV 1.95: `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-features`; `cargo test --doc`; `cargo llvm-cov --fail-under-lines 95`; `cargo deny check`.
- `deny.toml` — license allowlist (MIT, Apache-2.0, ISC, BSD-3-Clause), advisory gates.

**Dependencies:** Phase 4 (feature-complete library).

**Acceptance criteria covered:** `seshcookie-rs.AC10.1-7`.

**Done when:** `cargo publish --dry-run` exits 0; `cargo doc --no-deps` produces documentation with zero warnings; CI green on MSRV 1.95 and current stable; coverage report shows ≥ 95% line coverage of `src/` (excluding `examples/` and doc-test snippets); clippy clean; `cargo deny check` green; every doc example compiles and runs.
<!-- END_PHASE_5 -->

## Additional Considerations

**Threat model — what the library protects against.**

- **Cookie confidentiality.** An attacker who captures a cookie (e.g., via an unencrypted network path to an older client) cannot read the payload without the encryption key.
- **Cookie integrity.** Any bit-flip in ciphertext, tag, or nonce fails AEAD authentication. The library treats every such cookie as absent (`payload = None`); there is no ambiguous "partial" state.
- **Session-lifetime forgery.** `issued_at` is inside the authenticated plaintext, so a client cannot forge a cookie with a later `issued_at` to extend a session. Browser-side `Max-Age` is not trusted; the server-side `issued_at + max_age` check is authoritative.
- **Format-version downgrade.** `format_version` is authenticated, so an attacker cannot trick a future v2 server into running v1 parsing by replaying old-format bytes.

**Threat model — what the library does NOT protect against.**

- **XSS exfiltration of cookies.** Mitigated by `HttpOnly = true` default, but this library cannot prevent an XSS that targets the session via the application's own code running in the browser.
- **Replay of a stolen valid cookie within `max_age`.** Any valid cookie is honored. Consumers requiring short TTLs or revocation should choose a small `max_age`, or add their own revocation layer — for example, a "generation counter" field on the typed payload that the auth middleware rechecks against a server-side value (praxis does this). The library holds arbitrary `T` and does not impose this pattern.
- **CSRF.** Session cookies are sent by the browser automatically on cross-origin requests. `SameSite=Lax` default mitigates naive CSRF. Consumers requiring stronger protection should set `SameSite=Strict` or layer CSRF tokens on top.
- **Cookie size limits.** Browsers cap each cookie at ~4 KB. This library does not split payloads across multiple cookies. Keep session payloads compact (user ID + role claims, not full user profiles).

**Forward compatibility.** The `format_version` byte gates wire-format evolution. A v2 server can detect a v1 cookie, refuse to parse, and treat as absent — users re-log in. A v2 server that wants to accept v1 cookies can be designed by keeping the v1 decode path available, and because the version byte is authenticated, a v2 server reading a v1 cookie is doing so legitimately (not via tampering).

**Async discipline.** Every `Session<T>` handle method returns a `Future`. State mutexes are `tokio::sync::Mutex`. No `std::sync::Mutex` or `parking_lot::Mutex` exists in code this crate controls. Critical sections are O(1) memory operations — the lock is effectively uncontended per request. The library is correct under both the single-threaded and multi-threaded tokio runtimes.

**Multi-key rotation ergonomics.** `SessionKeys::with_fallback(&old)` supports a single fallback; `with_fallbacks(iter)` supports many. One fallback suffices during a short rotation window. Carrying many fallbacks for a long time increases decrypt CPU per request (each key is tried until one succeeds), but each AEAD open is fast (µs range), so a handful of keys is negligible. Operationally: deploy with `new` as primary and `old` as fallback; wait long enough for all active sessions to auto-migrate (conservatively, one `max_age`); redeploy with only `new` as primary.

**Cookie-splitting — deliberately not in v1.** If a consumer needs > 4 KB sessions, either the consumer should move data out-of-cookie (at which point seshcookie-rs is the wrong tool) or a v2 of the library can add opt-in multi-cookie splitting with an index byte in the envelope. v1 targets a single cookie and assumes payloads fit.

**Comparison with biscotti and tower-sessions.** The README documents this explicitly so users evaluating the space can pick correctly:
- `biscotti` — cookie-level crypto + rotation primitives, AES-GCM via the `cookie` crate's `PrivateJar`; no typed session layer, no middleware. Choose biscotti for cookie-level crypto without the session abstraction.
- `tower-sessions` — session-ID in cookie + pluggable backing store. Choose tower-sessions for stateful sessions with server-side storage.
- `seshcookie-rs` — stateless (no server state), typed (generic over `T`), ChaCha20-Poly1305 via `ring`, multi-key rotation, opt-in sliding refresh, Tower `Layer` + Axum extractor.
