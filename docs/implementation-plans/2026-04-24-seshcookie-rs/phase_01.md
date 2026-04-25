# seshcookie-rs Phase 1: Crypto and envelope primitives

**Goal:** Build a pure data-transformation core that encrypts typed payloads to base64url cookie values and decrypts them back, with rotation support and no HTTP-layer code.

**Architecture:** Four small modules under `src/`. `error.rs` holds the public `BuildError`. `keys.rs` validates user secrets and exposes `SessionKeys` (primary + ordered fallbacks). `aead.rs` wraps `ring::aead::LessSafeKey` for ChaCha20-Poly1305 seal/open and provides a rotation-aware `try_decrypt`. `envelope.rs` encodes/decodes the layer-1 plaintext (`format_version || issued_at(i64 LE seconds) || payload_json`). A small `codec.rs` glues envelope + AEAD + base64url into `encode_cookie` / `decode_cookie` — the composition unit Phase 3 will call from inside the Tower service. Everything in this phase is synchronous. No HTTP types are referenced.

**Tech Stack:** `ring 0.17` (ChaCha20-Poly1305, HKDF-SHA256, `SystemRandom`), `base64 0.22` (URL-safe no-pad), `thiserror 2`, `serde 1` + `serde_json 1`, `tokio 1` (with `sync` feature pinned for later phases, not used in Phase 1 code), `proptest 1` as a dev-dependency.

**Scope:** Phase 1 of 5 from `docs/design-plans/2026-04-24-seshcookie-rs.md`.

**Codebase verified:** 2026-04-24. Starting state: `Cargo.toml` has package metadata (license = MIT, description, keywords, categories) but empty `[dependencies]`; `src/lib.rs` is `#![doc = include_str!("../README.md")]`; no other source files. Test conventions per `CLAUDE.md`: tests must reference AC identifiers in test names or doc comments, time-sensitive tests take a `SystemTime` parameter, no wall-clock reads inside library code, clippy `-D warnings` clean, fmt clean, `cargo llvm-cov --fail-under-lines 95`. Unit tests live in inline `#[cfg(test)]` modules per Rust convention for pure primitives.

---

## Acceptance Criteria Coverage

This phase implements and tests:

### seshcookie-rs.AC1: Encrypt/decrypt round-trip
- **seshcookie-rs.AC1.1 Success:** A payload inserted via `session.insert(t).await` on one request is readable via `session.get().await == Some(t.clone())` on a subsequent request replaying the cookie, for any `T: Serialize + DeserializeOwned + Clone + PartialEq`.
- **seshcookie-rs.AC1.2 Success:** Round-trip preserves complex shapes: structs with nested types, `Vec<_>` fields, `Option<_>` fields, enum variants.
- **seshcookie-rs.AC1.3 Edge:** A payload serializing to 3.5 KB of JSON round-trips correctly and produces a cookie value under the 4 KB browser cap.
- **seshcookie-rs.AC1.4 Failure:** A single-byte flip anywhere in ciphertext, tag, or nonce causes AEAD authentication failure; handler sees `None`; no panic propagates.

### seshcookie-rs.AC2: Server-side expiry (envelope-level portion)
- **seshcookie-rs.AC2.1 Success:** A session issued at time T is still valid at `T + max_age - 1s`. *(Phase 1 portion: `decode_envelope` round-trips the exact `issued_at` value. The freshness comparison is implemented in Phase 2.)*
- **seshcookie-rs.AC2.3 Edge:** `issued_at` is inside the authenticated plaintext — tampering corrupts the AEAD tag and is rejected.

### seshcookie-rs.AC4: Multi-key rotation (decrypt path)
- **seshcookie-rs.AC4.1 Success:** A cookie encrypted under primary P decrypts via `SessionKeys::new(P)`; `decrypt_key_index = 0`; no rewrite. *(Phase 1 portion: `try_decrypt` returns `(plaintext, 0)`. Rewrite handling is Phase 2/3.)*
- **seshcookie-rs.AC4.2 Success:** A cookie encrypted under old key O decrypts via `SessionKeys::new(P).with_fallback(O)`; handler sees the payload. *(Phase 1 portion: `try_decrypt` returns `(plaintext, 1)`.)*
- **seshcookie-rs.AC4.5 Failure:** A cookie under an unknown key → handler sees `None`; no panic; response emits a cookie-delete. *(Phase 1 portion: `try_decrypt` returns `None`, no panic. Cookie-delete emission is Phase 3.)*
- **seshcookie-rs.AC4.6 Edge:** With `SessionKeys::new(P).with_fallbacks([O1, O2])`, a cookie encrypted under O2 still decrypts (order within fallbacks doesn't prevent match).

### seshcookie-rs.AC6: Silent fallback on malformed cookies (codec-level portion)
- **seshcookie-rs.AC6.1 Success:** A `Cookie` header containing a non-base64 value → handler sees `None`; request proceeds. *(Phase 1 portion: `decode_cookie` returns `None` on invalid base64.)*
- **seshcookie-rs.AC6.2 Success:** A cookie value shorter than 28 bytes → `None`. *(Ciphertext must be at least 12-byte nonce + 16-byte tag = 28 bytes.)*
- **seshcookie-rs.AC6.3 Success:** A base64-decoding cookie that fails AEAD authentication → `None`.
- **seshcookie-rs.AC6.4 Success:** A cookie that decrypts but has `format_version ≠ 1` → `None`.
- **seshcookie-rs.AC6.5 Success:** A cookie that decrypts with valid version but contains invalid JSON for `T` → `None`. *(Phase 1 portion: `serde_json::from_slice::<T>` surfaces `Err` on schema mismatch; later phases map the `Err` to `payload = None`.)*

### seshcookie-rs.AC7: Configuration and defaults (key validation portion)
- **seshcookie-rs.AC7.3 Failure:** `SessionLayer::new(SessionKeys::new(&[]), _)` → `BuildError::EmptyKey`. *(Phase 1 portion: `SessionKeys::new(&[])` returns `Err(BuildError::EmptyKey)`.)*
- **seshcookie-rs.AC7.4 Failure:** `SessionLayer::new(SessionKeys::new(&[0u8; 15]), _)` → `BuildError::ShortKey { len: 15 }`. *(Phase 1 portion: `SessionKeys::new(&[0u8; 15])` returns `Err(BuildError::ShortKey { len: 15 })`.)*
- **seshcookie-rs.AC7.5 Edge:** `SessionLayer::new` with a 16-byte secret succeeds (minimum length). *(Phase 1 portion: `SessionKeys::new(&[0u8; 16])` returns `Ok(_)`.)*

---

<!-- START_TASK_1 -->
### Task 1: Add Phase 1 dependencies and module declarations

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/Cargo.toml` — add `[dependencies]` entries (section exists but is empty) and a new `[dev-dependencies]` section.
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs:1` — keep the existing `#![doc = include_str!("../README.md")]`, then declare the new modules.

**Implementation:**

In `Cargo.toml`, populate `[dependencies]` and add `[dev-dependencies]`:

```toml
[dependencies]
ring = "0.17.14"
base64 = "0.22"
thiserror = "2"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["sync"] }

[dev-dependencies]
proptest = "1"
```

Notes for the engineer:
- `tokio` with `sync` only pulls in `Mutex`/`RwLock` without the runtime. Phase 1 code does not use tokio, but the dep is pinned here to freeze the resolver choice before Phase 2+ needs it — this keeps `Cargo.lock` stable across phases.
- Do not enable any tokio feature beyond `sync`. The project's `CLAUDE.md` forbids `parking_lot`, `std::sync::Mutex`, and `std::sync::RwLock` in code this crate controls.
- Pin `ring` to at least `0.17.12` (CLAUDE.md implies we track the `ring` security advisory posture). `0.17.14` is current; the `^0.17.14` Cargo semver means 0.17.14 or higher 0.17.x — acceptable.

In `src/lib.rs`, after the existing first line, add only the module declarations whose files already exist or are about to be created in Task 2 (`error` and `keys`). Tasks 3, 4, and 5 each add their own `mod X;` line when they create `src/X.rs`, so every task in this phase ends with a buildable crate.

```rust
#![doc = include_str!("../README.md")]

pub mod error;
mod keys;

pub use error::BuildError;
pub use keys::SessionKeys;
```

All modules except `error` are private at this stage — only their internals are used inside the crate. `BuildError` and `SessionKeys` are the only public items from Phase 1. Later tasks in this phase (aead, envelope, codec) remain `pub(crate)`-scoped and are not re-exported at the crate root; Phase 3 composes them.

**Verifies: None** (infrastructure — operational verification only).

**Verification:**

Because `src/keys.rs` and `src/error.rs` do not exist yet, `cargo build` will fail on the module declarations until Task 2 creates those files. That is expected — Task 1 is a preparatory scaffold.

To verify Cargo.toml's dep surface without invoking the compiler:

```bash
cargo tree --depth 1
```

Expected: lists `base64`, `ring`, `serde`, `serde_json`, `thiserror`, `tokio` as direct dependencies, and `proptest` as a dev-dependency.

**Commit:** `chore: add Phase 1 dependencies and declare error/keys modules`
<!-- END_TASK_1 -->

<!-- START_SUBCOMPONENT_A (tasks 2) -->
<!-- START_TASK_2 -->
### Task 2: Build error and session key validation

**Verifies:** seshcookie-rs.AC7.3, seshcookie-rs.AC7.4, seshcookie-rs.AC7.5

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/error.rs`
- Create: `/home/bpowers/src/seshcookie-rs/src/keys.rs`
- Tests live inline in `src/keys.rs` under `#[cfg(test)] mod tests { ... }`.

**Implementation:**

**`src/error.rs`** — defines `BuildError` only. It is the public error type a consumer sees when constructing `SessionKeys` or (in Phase 3) a `SessionLayer`. Keep the derive minimal (`Debug`, `Clone`, `PartialEq`, `Eq`, `thiserror::Error`) so it round-trips in tests.

```rust
/// Errors returned when constructing a [`crate::SessionKeys`] or (in later phases) a
/// `SessionLayer`. All variants indicate a caller misuse — none can occur during request
/// handling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// Caller provided an empty secret. At least 16 bytes of high-entropy keying material
    /// are required.
    #[error("secret key must not be empty")]
    EmptyKey,

    /// Caller provided a secret shorter than 16 bytes.
    #[error("secret must be at least 16 bytes, got {len}")]
    ShortKey { len: usize },
}
```

**`src/keys.rs`** — defines `SessionKeys` plus the internal HKDF-SHA256 derivation used by Phase 3's `SessionLayer::new`. The type holds raw IKM bytes and performs validation; the derived `LessSafeKey` wrappers live in `aead.rs`.

Key constants (used both here and by `aead.rs` at derivation time — export as `pub(crate)`):

```rust
pub(crate) const MIN_KEY_BYTES: usize = 16;
pub(crate) const DERIVED_KEY_LEN: usize = 32;

/// Fixed HKDF salt context. Derivation uses SHA-256 of these bytes, giving a 32-byte salt
/// that provides domain separation between this crate and any other user of HKDF-SHA256
/// with the same IKM.
pub(crate) const HKDF_SALT_CONTEXT: &[u8] = b"seshcookie-rs-v1-salt";

/// HKDF info parameter. Binds the derived key to this crate version and the chosen AEAD
/// algorithm.
pub(crate) const HKDF_INFO: &[u8] = b"seshcookie-rs v1 ChaCha20-Poly1305 session";
```

`SessionKeys` shape:

```rust
#[derive(Clone)]
pub struct SessionKeys {
    primary: Vec<u8>,
    fallbacks: Vec<Vec<u8>>,
}

impl SessionKeys {
    /// Construct a new key list from a single primary secret.
    /// Returns `BuildError::EmptyKey` if `primary.is_empty()`,
    /// or `BuildError::ShortKey { len }` if `primary.len() < MIN_KEY_BYTES`.
    pub fn new(primary: &[u8]) -> Result<Self, BuildError> { /* validate; store */ }

    /// Append a single fallback secret. Same validation rules as `new`.
    pub fn with_fallback(mut self, fallback: &[u8]) -> Result<Self, BuildError> { /* validate; append; Ok(self) */ }

    /// Append zero or more fallback secrets in iterator order. Same validation rules.
    /// If any fallback fails validation, no state is mutated (validate-all-then-append).
    pub fn with_fallbacks<I, B>(mut self, iter: I) -> Result<Self, BuildError>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    { /* collect into Vec<Vec<u8>>; validate each; append all */ }

    /// Number of keys total (1 + fallback count). pub(crate) — used by tests to
    /// verify key-list length; not on the Phase 3 request-path hot code (which uses
    /// `ikm_in_order()` directly).
    pub(crate) fn total_keys(&self) -> usize { 1 + self.fallbacks.len() }

    /// Ordered iterator: primary first, then fallbacks in insertion order. pub(crate).
    pub(crate) fn ikm_in_order(&self) -> impl Iterator<Item = &[u8]> { /* chain */ }
}
```

Validation helper (private to keys.rs):

```rust
fn validate_ikm(bytes: &[u8]) -> Result<(), BuildError> {
    if bytes.is_empty() { return Err(BuildError::EmptyKey); }
    if bytes.len() < MIN_KEY_BYTES { return Err(BuildError::ShortKey { len: bytes.len() }); }
    Ok(())
}
```

**Testing:**

Tests must verify each AC case listed in "Verifies" above. Inline `#[cfg(test)]` module in `src/keys.rs`. Each test name or an adjacent doc comment must reference the AC identifier (project convention from `CLAUDE.md`).

- **seshcookie-rs.AC7.3:** `SessionKeys::new(&[])` returns `Err(BuildError::EmptyKey)`. Also verify `with_fallback(&[])` on a valid `SessionKeys` returns `Err(BuildError::EmptyKey)` and leaves the original consumed (method is owned-self, so this falls out naturally).
- **seshcookie-rs.AC7.4:** `SessionKeys::new(&[0u8; 15])` returns `Err(BuildError::ShortKey { len: 15 })` — assert the `len` field is 15. Also verify the same error shape for `with_fallback(&[0u8; 7])`. Also verify `with_fallbacks([&[0u8; 16][..], &[0u8; 5][..]])` returns `Err(BuildError::ShortKey { len: 5 })` and produces no partial mutation (the method signature consumes `self`, but the early-return-before-any-append property must be tested by observing the returned error alone — the failure does not half-append).
- **seshcookie-rs.AC7.5:** `SessionKeys::new(&[0u8; 16])` returns `Ok(_)` with `total_keys() == 1`. Also verify `with_fallback(&[0u8; 16])` returns `Ok(_)` with `total_keys() == 2` and `ikm_in_order()` yields the primary first, then the fallback.
- Additional tests (non-AC, sanity):
  - `with_fallbacks` accepts an `Iterator` over `&[u8]`, `Vec<u8>`, and `[u8; N]` — this exercises the `B: AsRef<[u8]>` bound.
  - `total_keys()` equals `1 + fallbacks.len()`.

Follow project testing patterns. Task-implementor generates actual test code at execution time with fresh codebase context.

**Verification:**

```bash
cargo build
cargo test --lib keys::
cargo clippy --all-targets --all-features -- -D warnings
```

Expected: build succeeds, all `keys::tests::*` tests pass, clippy clean.

**Commit:** `feat: add BuildError and SessionKeys with secret validation`
<!-- END_TASK_2 -->
<!-- END_SUBCOMPONENT_A -->

<!-- START_SUBCOMPONENT_B (tasks 3) -->
<!-- START_TASK_3 -->
### Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt)

**Verifies:** seshcookie-rs.AC1.4, seshcookie-rs.AC2.3, seshcookie-rs.AC4.1, seshcookie-rs.AC4.2, seshcookie-rs.AC4.5, seshcookie-rs.AC4.6, seshcookie-rs.AC6.2

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/aead.rs`
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs` — add `mod aead;` (keeps module list sorted).
- Tests live inline in `src/aead.rs` under `#[cfg(test)] mod tests { ... }`.

**Implementation:**

Public surface (crate-internal):

```rust
pub(crate) struct DerivedKey {
    sealing: ring::aead::LessSafeKey,
}

impl DerivedKey {
    /// HKDF-SHA256 derive a 32-byte ChaCha20-Poly1305 key from the given IKM.
    /// Uses the fixed `HKDF_SALT_CONTEXT` (hashed to 32 bytes via SHA-256) and the
    /// version-bound `HKDF_INFO` from `keys.rs`.
    pub(crate) fn derive(ikm: &[u8]) -> Self { /* see below */ }
}

/// ChaCha20-Poly1305 seal with a fresh random 12-byte nonce drawn from `rng`.
/// Output layout: `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
/// Total length == plaintext.len() + 28.
pub(crate) fn seal(
    key: &DerivedKey,
    rng: &dyn ring::rand::SecureRandom,
    plaintext: &[u8],
) -> Vec<u8> { /* see below */ }

/// Attempt to decrypt `payload = nonce(12) || ciphertext || tag(16)` against an ordered
/// slice of keys. Returns `Some((plaintext, decrypt_key_index))` on the first key that
/// authenticates, `None` if no key succeeds or the input is shorter than 28 bytes.
pub(crate) fn try_decrypt(
    keys: &[DerivedKey],
    payload: &[u8],
) -> Option<(Vec<u8>, usize)> { /* see below */ }
```

**`DerivedKey::derive` — HKDF construction.** Per the research (Phase 1C), `ring::hkdf::Prk::expand` takes any `L: KeyType` to set the output length. Because `&ring::aead::CHACHA20_POLY1305` implements `KeyType` with `len() == 32`, we can thread it through directly to derive exactly the right key length without a newtype:

```rust
use ring::{aead, digest, hkdf};
use crate::keys::{HKDF_INFO, HKDF_SALT_CONTEXT};

pub(crate) fn derive(ikm: &[u8]) -> Self {
    let salt_digest = digest::digest(&digest::SHA256, HKDF_SALT_CONTEXT);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt_digest.as_ref());
    let prk = salt.extract(ikm);
    let okm = prk
        .expand(&[HKDF_INFO], &aead::CHACHA20_POLY1305)
        .expect("static KeyType implementation returns finite, correct length");
    let mut raw = [0u8; 32];
    okm.fill(&mut raw)
        .expect("okm length matches output buffer (both 32 bytes)");
    let unbound = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &raw)
        .expect("raw is exactly 32 bytes, matching CHACHA20_POLY1305 key length");
    DerivedKey { sealing: aead::LessSafeKey::new(unbound) }
}
```

Panics are only on assertions about static data — HKDF expansion to a valid `KeyType` length cannot fail at runtime for correct inputs. The `.expect` strings document the invariants.

**`seal` — random-nonce ChaCha20-Poly1305.** The ring `seal_in_place_append_tag` takes a `Vec<u8>` (which implements `AsMut<[u8]> + Extend<&u8>`), appends the tag to it, and returns `Result<(), Unspecified>`. Layout the output buffer as `nonce (12B) || plaintext`, then seal in place, which overwrites the plaintext region with ciphertext and appends the 16-byte tag:

```rust
pub(crate) fn seal(key: &DerivedKey, rng: &dyn ring::rand::SecureRandom, plaintext: &[u8]) -> Vec<u8> {
    use ring::rand::SecureRandom;
    let mut out = Vec::with_capacity(12 + plaintext.len() + 16);
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .expect("SystemRandom::fill only fails on OS RNG initialization failure");
    out.extend_from_slice(&nonce_bytes);

    // Copy plaintext into out, then seal the tail in place (the first 12 bytes remain the
    // nonce, untouched by seal_in_place_append_tag).
    let nonce_len = out.len();
    out.extend_from_slice(plaintext);

    // Build a Nonce value. ring's API gives us a compile-time-sized accessor; since we
    // already own the 12-byte array, use the array form.
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);

    // Seal on the ciphertext region only. ring's seal_in_place_append_tag takes the full
    // buffer; we give it a sub-buffer from nonce_len.. by using a wrapper. But the method
    // signature requires ownership of the buffer. Simpler path: seal into a separate Vec
    // and concatenate.
    let mut payload_only: Vec<u8> = plaintext.to_vec();
    key.sealing
        .seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut payload_only)
        .expect("ring ChaCha20-Poly1305 seal never fails for valid inputs");

    // out currently = [nonce_12, plaintext_copy] — truncate back to just the nonce and append sealed.
    out.truncate(nonce_len);
    out.extend_from_slice(&payload_only);
    out
}
```

*Note:* `seal_in_place_append_tag` grows the buffer by exactly 16 bytes (the tag). The resulting `out` has `12 + plaintext.len() + 16` bytes: nonce || ciphertext || tag. This matches the cookie-value layout.

**`try_decrypt` — rotation-aware open.** Slices the payload into nonce and ciphertext-plus-tag, then iterates keys in order; the first `open_in_place` that succeeds wins:

```rust
pub(crate) fn try_decrypt(keys: &[DerivedKey], payload: &[u8]) -> Option<(Vec<u8>, usize)> {
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;
    const MIN_LEN: usize = NONCE_LEN + TAG_LEN;  // 28

    if payload.len() < MIN_LEN { return None; }

    let (nonce_slice, ct_plus_tag) = payload.split_at(NONCE_LEN);
    let nonce_array: [u8; NONCE_LEN] = nonce_slice.try_into().ok()?;

    for (idx, key) in keys.iter().enumerate() {
        // Each attempt needs its own mutable buffer since open_in_place mutates it.
        let mut buf = ct_plus_tag.to_vec();
        let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_array);
        if let Ok(plain) =
            key.sealing.open_in_place(nonce, ring::aead::Aad::empty(), &mut buf)
        {
            let plain_len = plain.len();
            buf.truncate(plain_len);  // drop the tag bytes
            return Some((buf, idx));
        }
    }
    None
}
```

Allocating a fresh buffer per key attempt is correct; Phase 1's correctness is the priority. Typical deployments carry 0–2 fallback keys, so the allocation cost is bounded.

**Testing:**

Tests must verify each AC case listed in "Verifies" above.

- **seshcookie-rs.AC1.4:** For a sealed cookie, flipping any single byte in the nonce, ciphertext, or tag causes `try_decrypt` to return `None`. Write a helper that seals a fixed plaintext, then iterates every byte position and tests one bit-flip at each — the test passes if every mutation yields `None`. No panics.
- **seshcookie-rs.AC2.3:** Directly seal a plaintext that embeds a known `issued_at` byte pattern in the middle (e.g., plaintext = `[1, 42, 0, 0, 0, 0, 0, 0, 0, ...]` simulating layer-1 bytes); flip one bit inside the byte range corresponding to `issued_at` (bytes 1..9 after the seal's nonce prefix). Confirm `try_decrypt` → `None` (the tag check covers the plaintext region).
- **seshcookie-rs.AC4.1:** Derive a single key K; seal with K; `try_decrypt(&[K], sealed)` → `Some((plaintext, 0))`.
- **seshcookie-rs.AC4.2:** Derive two keys P and O (distinct IKMs); seal with O; `try_decrypt(&[P, O], sealed)` → `Some((plaintext, 1))`.
- **seshcookie-rs.AC4.5:** Seal with key X; `try_decrypt(&[P, O], sealed)` where `X != P && X != O` → `None`. Test must assert no panic (use `assert!(matches!(..., None))`, not `unwrap`).
- **seshcookie-rs.AC4.6:** Derive three keys P, O1, O2 (distinct IKMs); seal with O2; `try_decrypt(&[P, O1, O2], sealed)` → `Some((plaintext, 2))`.
- **seshcookie-rs.AC6.2:** `try_decrypt(&[K], &[])` → `None`; `try_decrypt(&[K], &[0u8; 27])` → `None`; `try_decrypt(&[K], &[0u8; 28])` → `None` (not a valid authenticated cookie, so also rejected). Note: length-28 input should return `None` because the tag won't authenticate; the minimum-length check is an early return for lengths `< 28`.
- Additional tests (non-AC, sanity):
  - **Seal output shape:** `seal(key, rng, plaintext)` returns a `Vec<u8>` of length exactly `12 + plaintext.len() + 16`. Verify on several plaintext sizes (0 bytes, 1 byte, 100 bytes, 3000 bytes).
  - **Seal round-trip:** `try_decrypt(&[key], &seal(key, rng, pt))` returns `Some((pt, 0))` for plaintext sizes `0..=3000`.
  - **100 distinct nonces:** Seal the same plaintext 100 times; collect the first 12 bytes of each output; assert the 100 nonces are pairwise distinct (use a `HashSet`).
  - **Derive determinism:** `DerivedKey::derive(ikm)` produces identical sealing behavior on two successive invocations (seal+open a probe payload).
  - **Derive domain separation:** Deriving from `ikm = b"same-material"` and sealing with the resulting key, then attempting to open with a key derived from a hypothetical-alternative info string (test fixture), must fail. (Implementation note: this exercises the fixed `HKDF_INFO` binding. Use a test-only helper that re-derives with a different info string via a direct `ring::hkdf` call to construct the "wrong" key.)

Test harness: use `ring::rand::SystemRandom::new()` as the RNG. There's no need to mock it; the nonce distinctness test validates real-RNG behavior.

**Verification:**

```bash
cargo test --lib aead::
```

Expected: all `aead::tests::*` tests pass.

```bash
cargo build
```

Expected: library compiles (no forward references to `envelope` or `codec` yet — those are declared in Tasks 4 and 5).

**Commit:** `feat: add ChaCha20-Poly1305 AEAD with HKDF-SHA256 derivation and rotation-aware decrypt`
<!-- END_TASK_3 -->
<!-- END_SUBCOMPONENT_B -->

<!-- START_SUBCOMPONENT_C (tasks 4) -->
<!-- START_TASK_4 -->
### Task 4: Envelope codec (layer-1 plaintext format)

**Verifies:** seshcookie-rs.AC2.1 (envelope portion), seshcookie-rs.AC6.4

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/envelope.rs`
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs` — add `mod envelope;`.
- Tests live inline in `src/envelope.rs` under `#[cfg(test)] mod tests { ... }`.

**Implementation:**

Public surface (crate-internal):

```rust
/// Layer-1 plaintext format version. Bumping this byte is the sole way to evolve the
/// authenticated envelope format. Because it lives inside the AEAD plaintext, an attacker
/// cannot downgrade a future v2 server to v1 parsing by replaying old bytes.
pub(crate) const FORMAT_VERSION: u8 = 1;

/// Header length: 1 byte version + 8 bytes i64 LE issued_at seconds.
pub(crate) const HEADER_LEN: usize = 9;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnvelopeError {
    /// Plaintext shorter than `HEADER_LEN`.
    TooShort,
    /// `format_version` byte did not equal `FORMAT_VERSION`. Carries the actual byte for
    /// diagnostics.
    BadVersion(u8),
}

/// Build the layer-1 plaintext: `version(1) || issued_at_secs(i64 LE) || payload_json`.
///
/// `issued_at` is converted to seconds since the UNIX epoch via `duration_since`.
/// Values at or after `UNIX_EPOCH` (the only realistic case — production always uses
/// `SystemTime::now` or a test clock returning a recent time) round-trip exactly.
/// Pre-epoch `SystemTime` values encode as negative `i64` seconds and round-trip
/// unchanged for any value representable in `i64::MIN..=i64::MAX`; values outside
/// that range are silently clamped to `i64::MIN` / `i64::MAX` (they should never
/// arise in practice).
pub(crate) fn encode_envelope(issued_at: SystemTime, payload_json: &[u8]) -> Vec<u8>;

/// Parse a layer-1 plaintext back into `(issued_at, payload_json)`. `payload_json` is
/// returned as a fresh `Vec<u8>` (allocated by copy) because the upstream caller
/// (Phase 3) holds the containing ciphertext in a reusable buffer.
pub(crate) fn decode_envelope(bytes: &[u8]) -> Result<(SystemTime, Vec<u8>), EnvelopeError>;
```

**`encode_envelope` logic:**

```rust
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn encode_envelope(issued_at: SystemTime, payload_json: &[u8]) -> Vec<u8> {
    let secs: i64 = match issued_at.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        // Pre-epoch times produce an error; convert to negative seconds.
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    };
    let mut out = Vec::with_capacity(HEADER_LEN + payload_json.len());
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&secs.to_le_bytes());
    out.extend_from_slice(payload_json);
    out
}
```

**`decode_envelope` logic:**

```rust
pub(crate) fn decode_envelope(bytes: &[u8]) -> Result<(SystemTime, Vec<u8>), EnvelopeError> {
    if bytes.len() < HEADER_LEN { return Err(EnvelopeError::TooShort); }
    if bytes[0] != FORMAT_VERSION { return Err(EnvelopeError::BadVersion(bytes[0])); }

    let secs_bytes: [u8; 8] = bytes[1..HEADER_LEN].try_into()
        .expect("slice length is HEADER_LEN - 1 == 8, try_into infallible");
    let secs = i64::from_le_bytes(secs_bytes);
    let issued_at = if secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(secs as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs())
    };
    let payload = bytes[HEADER_LEN..].to_vec();
    Ok((issued_at, payload))
}
```

Note: `secs.unsigned_abs()` yields `u64` even for `i64::MIN` without overflow.

**Testing:**

Tests must verify each AC case listed in "Verifies" above. Inline `#[cfg(test)]` module.

- **seshcookie-rs.AC2.1 (envelope portion):** Encode an envelope with `issued_at = UNIX_EPOCH + Duration::from_secs(1_700_000_000)` and an arbitrary payload; `decode_envelope` returns `(UNIX_EPOCH + Duration::from_secs(1_700_000_000), payload_bytes)`. Verify the `issued_at` returned equals the encoded value exactly, and equality holds across several representative times (epoch, epoch + 1 year, a far-future time).
- **seshcookie-rs.AC6.4:** Craft `bytes = [2, 0, 0, 0, 0, 0, 0, 0, 0]` (a valid-length envelope with `format_version = 2`); `decode_envelope(&bytes)` returns `Err(EnvelopeError::BadVersion(2))`. Also test versions 0, 3, 255.
- Additional tests (non-AC, sanity):
  - **Format byte position:** `encode_envelope(some_time, &[])` returns `bytes` where `bytes[0] == 1` and `bytes.len() == HEADER_LEN`.
  - **Little-endian seconds:** Encode with `issued_at = UNIX_EPOCH + Duration::from_secs(0x01020304_05060708)`. Assert `bytes[1..9] == [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]`.
  - **Payload passthrough:** Encode then decode with a payload of `[42, 42, 42]`; decoded payload equals `[42, 42, 42]`.
  - **`EnvelopeError::TooShort`:** `decode_envelope(&[])` → `Err(TooShort)`; `decode_envelope(&[1, 0, 0, 0, 0, 0, 0, 0])` (8 bytes, one short) → `Err(TooShort)`.
  - **Empty payload:** `encode_envelope(now, &[])` produces `HEADER_LEN` bytes; `decode_envelope` on those returns `(now, vec![])`.
  - **Pre-epoch time round-trip:** `encode_envelope(UNIX_EPOCH - Duration::from_secs(1000), &[])` then decode returns a `SystemTime` that equals `UNIX_EPOCH - Duration::from_secs(1000)`. (This is an edge case for negative-seconds handling, not a product requirement.)

Follow project testing patterns.

**Verification:**

```bash
cargo test --lib envelope::
cargo build
```

Expected: all envelope tests pass; library compiles.

**Commit:** `feat: add layer-1 envelope codec with authenticated format version`
<!-- END_TASK_4 -->
<!-- END_SUBCOMPONENT_C -->

<!-- START_SUBCOMPONENT_D (tasks 5) -->
<!-- START_TASK_5 -->
### Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest

**Verifies:** seshcookie-rs.AC1.1, seshcookie-rs.AC1.2, seshcookie-rs.AC1.3, seshcookie-rs.AC1.4, seshcookie-rs.AC4.1, seshcookie-rs.AC4.2, seshcookie-rs.AC4.6, seshcookie-rs.AC6.1, seshcookie-rs.AC6.3, seshcookie-rs.AC6.5

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/codec.rs`
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs` — add `mod codec;`.
- Tests live inline in `src/codec.rs` under `#[cfg(test)] mod tests { ... }`.

**Implementation:**

`codec.rs` composes the three lower layers into two crate-internal functions that Phase 3's `SessionService` will call on request and response paths:

```rust
use std::time::SystemTime;

use crate::aead::{self, DerivedKey};
use crate::envelope::{self, EnvelopeError};

/// Encode a typed layer-1 plaintext to a cookie value.
///
/// 1. Build layer-1 plaintext: `version || issued_at || payload_json`.
/// 2. AEAD-seal with `key` and a fresh random nonce from `rng`.
/// 3. Base64url-no-pad encode `nonce || ciphertext || tag`.
pub(crate) fn encode_cookie(
    key: &DerivedKey,
    rng: &dyn ring::rand::SecureRandom,
    issued_at: SystemTime,
    payload_json: &[u8],
) -> String {
    let layer1 = envelope::encode_envelope(issued_at, payload_json);
    let sealed = aead::seal(key, rng, &layer1);
    use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
    BASE64_URL_SAFE_NO_PAD.encode(&sealed)
}

/// Decode a cookie value into `(issued_at, payload_json, decrypt_key_index)`.
///
/// Returns `None` on any of:
/// - base64 decode failure (seshcookie-rs.AC6.1)
/// - ciphertext shorter than 28 bytes (seshcookie-rs.AC6.2)
/// - AEAD authentication failure against all supplied keys (seshcookie-rs.AC6.3,
///   seshcookie-rs.AC4.5)
/// - envelope decode failure: too-short plaintext or wrong format version
///   (seshcookie-rs.AC6.4)
pub(crate) fn decode_cookie(
    keys: &[DerivedKey],
    cookie_value: &str,
) -> Option<(SystemTime, Vec<u8>, usize)> {
    use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
    let sealed = BASE64_URL_SAFE_NO_PAD.decode(cookie_value).ok()?;
    let (layer1, key_index) = aead::try_decrypt(keys, &sealed)?;
    let (issued_at, payload_json) = envelope::decode_envelope(&layer1).ok()?;
    Some((issued_at, payload_json, key_index))
}
```

Both functions are `pub(crate)` — not part of the public library surface. Phase 3's `SessionService::call` will invoke them directly.

**Testing:**

Tests must verify each AC case listed in "Verifies" above. Inline `#[cfg(test)]` module.

Use this test payload type across tests (derived from the design's requirement that `T: Serialize + DeserializeOwned + Clone + PartialEq`):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
    struct Inner { id: u64, tag: String }

    #[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
    enum Role { Admin, Member(u32), Guest }

    #[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
    struct TestPayload {
        user_id: u64,
        email: Option<String>,
        roles: Vec<Role>,
        nested: Option<Inner>,
    }

    // Helper: derive a `DerivedKey` from fixed IKM; shared across tests.
    fn key_from(ikm: &[u8]) -> DerivedKey { DerivedKey::derive(ikm) }
}
```

- **seshcookie-rs.AC1.1 + AC4.1:** End-to-end round-trip through a single-key list.
  - Build a `TestPayload` with `user_id = 42, email = Some("a@b".into()), roles = vec![Role::Admin, Role::Member(7)], nested = Some(Inner { id: 1, tag: "x".into() })`.
  - `payload_json = serde_json::to_vec(&payload).unwrap()`.
  - `cookie = encode_cookie(&k, &rng, issued_at, &payload_json)`.
  - `let (t, bytes, idx) = decode_cookie(&[k], &cookie).unwrap();`
  - Assert `t == issued_at` (exact `SystemTime` equality), `idx == 0`, and `serde_json::from_slice::<TestPayload>(&bytes).unwrap() == payload`.
- **seshcookie-rs.AC1.2:** Same as above but using the `TestPayload` with deeply-nested `Inner` and a variety of `Role` enum variants (`Role::Admin`, `Role::Member(n)`, `Role::Guest`). Verify round-trip preserves all variants and nested shapes.
- **seshcookie-rs.AC1.3:** Build a payload whose `serde_json::to_vec` output is approximately 3.5 KB (e.g., `roles: vec![Role::Member(n); 420]` or a long padded string). Encode; assert `cookie.len() < 4096` (4 KB browser cap). Decode; assert the round-tripped payload equals the original.
- **seshcookie-rs.AC1.4:** Encode a cookie, then iterate each byte position of the base64 decoded bytes: flip one bit, re-encode to base64, call `decode_cookie` — assert `None` for every flip. No panics. (This is the whole-cookie-level analogue of the AEAD-level tamper test in Task 3; it must pass even on bit flips in what would be the nonce, the ciphertext, or the tag.)
- **seshcookie-rs.AC4.2:** Two keys `P, O` from distinct IKMs. Seal with `O` via `encode_cookie(&DerivedKey::derive(O_ikm), ...)`. `decode_cookie(&[P, O], &cookie)` → `Some((t, bytes, 1))`.
- **seshcookie-rs.AC4.6:** Three keys `P, O1, O2`. Seal with `O2`. `decode_cookie(&[P, O1, O2], &cookie)` → `Some((_, _, 2))`.
- **seshcookie-rs.AC6.1:** `decode_cookie(&[k], "@@@not-valid-base64@@@")` → `None`. Also test a string with base64 characters but invalid padding/length for the URL-safe no-pad alphabet.
- **seshcookie-rs.AC6.3:** Seal with key `X`, attempt to decrypt with `&[k1, k2]` where none equals `X`. Result: `None`.
- **seshcookie-rs.AC6.5 (bytes-level portion):** Encode a cookie whose payload_json is `serde_json::to_vec(&"just a string")` (valid JSON but schema mismatch for `TestPayload`). `decode_cookie` succeeds and returns the bytes. Then `serde_json::from_slice::<TestPayload>(&bytes)` returns `Err`. This demonstrates the boundary behavior that Phase 3 maps to `payload = None`.
- **Proptest property — round-trip under arbitrary key-list orderings (covers AC1.1, AC4.1, AC4.2, AC4.6):**

```rust
use proptest::prelude::*;

proptest! {
    // seshcookie-rs.AC1.1, seshcookie-rs.AC4.1, seshcookie-rs.AC4.2, seshcookie-rs.AC4.6
    #[test]
    fn prop_roundtrip_under_any_rotation_order(
        payload_bytes in prop::collection::vec(any::<u8>(), 0..3072),
        extra_keys in prop::collection::vec(
            prop::collection::vec(any::<u8>(), 16..32),
            0..4usize,
        ),
        sealing_index in 0usize..5,
    ) {
        let rng = ring::rand::SystemRandom::new();
        let primary_ikm = [0x11u8; 16];
        let all_ikms: Vec<Vec<u8>> = std::iter::once(primary_ikm.to_vec())
            .chain(extra_keys.into_iter())
            .collect();
        let idx = sealing_index % all_ikms.len();
        let keys: Vec<DerivedKey> = all_ikms.iter().map(|k| DerivedKey::derive(k)).collect();

        let issued_at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        let cookie = encode_cookie(&keys[idx], &rng, issued_at, &payload_bytes);
        let (t, bytes, returned_idx) = decode_cookie(&keys, &cookie).unwrap();

        prop_assert_eq!(t, issued_at);
        prop_assert_eq!(bytes, payload_bytes);
        prop_assert_eq!(returned_idx, idx);
    }
}
```

Size bound `0..3072` matches Phase 1 "Done when" wording ("arbitrary payloads up to 3 KB"). The property test covers encode_cookie/decode_cookie on arbitrary payloads and arbitrary rotation positions simultaneously.

**Verification:**

```bash
cargo test --lib codec::
```

Expected: all `codec::tests::*` tests pass, including the proptest property.

```bash
cargo build --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Expected: build clean, clippy clean, fmt clean.

```bash
cargo test --lib
```

Expected: all Phase 1 tests (keys, aead, envelope, codec) pass together.

**Commit:** `feat: add cookie codec composing envelope + AEAD + base64url with proptest round-trip`
<!-- END_TASK_5 -->
<!-- END_SUBCOMPONENT_D -->

---

## Phase 1 completion checklist

- [ ] `cargo build` succeeds with the new deps.
- [ ] `cargo test --lib` — all unit tests and the proptest pass.
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` is clean.
- [ ] `cargo fmt --check` is clean.
- [ ] Every test function name or an adjacent doc comment references the AC identifier it covers (grep `seshcookie-rs.AC` across `src/`).
- [ ] Every `pub` item in `src/error.rs` and `src/keys.rs` has a doc comment (doc examples added in Phase 5 when the full public API is assembled — Phase 1's public items are stable enough now to document).
- [ ] 100 successive seal operations with the same key produce 100 distinct nonces (covered by Task 3 tests).
- [ ] Tamper detection covers nonce, ciphertext, and tag regions (covered by Task 3 + Task 5).
- [ ] Rotation-decrypt returns the correct `decrypt_key_index` for every position in the key list (covered by Task 3 + Task 5 proptest).

When all boxes check, Phase 1 is done and Phase 2 can begin.
