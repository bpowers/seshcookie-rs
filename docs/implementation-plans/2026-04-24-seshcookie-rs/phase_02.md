# seshcookie-rs Phase 2: SessionState and rewrite decision engine

**Goal:** A pure-logic state machine that holds per-request session state and decides what the response path should emit — one cookie, a cookie-delete, or nothing — covering rotation migration, expired-cookie cleanup, and opt-in sliding refresh. No HTTP-layer code.

**Architecture:** One new module, `src/state.rs`, containing: the `SessionState<T>` struct (shared across request and response paths), the `DecodedCookie<T>` input type that the Phase 3 request path will build from `codec::decode_cookie` + `serde_json::from_slice`, a `from_decrypt` constructor that enforces server-side expiry, a `sha256` helper, and the pure `should_rewrite` decision function returning a `RewriteAction` enum. Every function is synchronous and takes `now: SystemTime` as a parameter — no wall-clock reads inside library code, per project convention.

**Tech Stack:** `ring::digest::SHA256` for the layer-1 plaintext hash (already added in Phase 1), `std::time::{SystemTime, Duration}`, `serde::Serialize` for the bound on `should_rewrite` (payload must serialize to JSON to compute the candidate hash).

**Scope:** Phase 2 of 5 from `docs/design-plans/2026-04-24-seshcookie-rs.md`.

**Codebase verified:** 2026-04-24. Starting state for Phase 2 execution assumes Phase 1 is complete: `src/{keys,aead,envelope,codec,error}.rs` exist and expose the crate-internal primitives Phase 2 imports. `src/state.rs` does not yet exist; no `SessionConfig` or `src/config.rs` exists (Phase 3 introduces those). The codebase investigator confirmed no blockers and that `ring::digest` is unconditionally available via the Phase 1 `ring = "0.17.14"` dep.

---

## Acceptance Criteria Coverage

This phase implements and tests:

### seshcookie-rs.AC2: Server-side expiry (state-machine portion)
- **seshcookie-rs.AC2.2 Failure:** The same session is rejected at `T + max_age + 1s`; handler sees `None`; response emits a cookie-delete `Set-Cookie` to clean up the browser's stale cookie. *(Phase 2 portion: `from_decrypt` sets `payload = None` and `needs_rewrite = true` for expired cookies; `should_rewrite` returns `RewriteAction::Delete`. The HTTP Set-Cookie emission lands in Phase 3.)*

### seshcookie-rs.AC3: Cookie rewrite discipline (no-churn)
- **seshcookie-rs.AC3.1 Success:** A read-only handler (only `session.get().await`) emits zero `Set-Cookie` headers.
- **seshcookie-rs.AC3.2 Success:** `session.insert(same_value).await` emits zero `Set-Cookie` headers (hash-compare suppression).
- **seshcookie-rs.AC3.3 Success:** `session.insert(different_value).await` emits exactly one `Set-Cookie` with the new encrypted payload.
- **seshcookie-rs.AC3.4 Success:** `session.modify(|_|()).await` (no-op closure) emits zero `Set-Cookie` headers.
- **seshcookie-rs.AC3.5 Success:** `session.clear().await` on a request with a valid cookie emits exactly one `Set-Cookie` with empty value, `Max-Age=0`, `Expires` in the past; same `Path`/`Domain` as the set.
- **seshcookie-rs.AC3.6 Edge:** `session.clear().await` on a request without a session cookie emits zero `Set-Cookie` headers.

### seshcookie-rs.AC4: Multi-key rotation (state-machine portion)
- **seshcookie-rs.AC4.3 Success:** The fallback-decrypt path emits exactly one `Set-Cookie` encrypted with primary P; subsequent requests decrypt at index 0. *(Phase 2 portion: `from_decrypt` sets `needs_rewrite = true` when `decrypt_key_index != 0`; `should_rewrite` returns `RewriteAction::Emit`. The primary-key encryption happens in Phase 3.)*
- **seshcookie-rs.AC4.4 Success:** Rotation-triggered rewrite preserves the original `issued_at` (no session-lifetime extension). *(Phase 2 portion: `should_rewrite`'s `Emit` returns the incoming `issued_at` for rotation-only rewrites.)*

### seshcookie-rs.AC8: Sliding refresh (opt-in)
- **seshcookie-rs.AC8.1 Success:** With `refresh_after(None)` (default), a session 23h old under a 24h `max_age` reads with zero `Set-Cookie` emissions.
- **seshcookie-rs.AC8.2 Success:** With `refresh_after(Some(1h))`, a session issued 30 min ago reads without a `Set-Cookie` emission (within refresh window).
- **seshcookie-rs.AC8.3 Success:** With `refresh_after(Some(1h))` and `max_age(24h)`, a session issued 2h ago reads; response emits exactly one `Set-Cookie` with same payload but `issued_at = now`.
- **seshcookie-rs.AC8.4 Edge:** Simultaneous refresh-triggered rewrite + rotation migration → one `Set-Cookie` reflecting both: bumped `issued_at` and primary-key encryption.
- **seshcookie-rs.AC8.5 Edge:** With `refresh_after(Some(1h))`, a session 25h old under `max_age(24h)` is rejected as expired — not refreshed.

---

<!-- START_SUBCOMPONENT_A (tasks 1) -->
<!-- START_TASK_1 -->
### Task 1: SessionState types and from_decrypt constructor

**Verifies:** seshcookie-rs.AC2.2 (state-machine portion), seshcookie-rs.AC4.3 (from_decrypt rotation flag portion)

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/state.rs`
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs` — add `mod state;` (keeps the module list sorted: `aead`, `codec`, `envelope`, `error`, `keys`, `state`).
- Tests live inline in `src/state.rs` under `#[cfg(test)] mod tests { ... }`.

**Implementation:**

Module content:

```rust
//! Per-request session state plus the pure decision function that the Tower service
//! (Phase 3) calls on the response path to decide whether to emit, delete, or skip the
//! Set-Cookie header.

use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::envelope;

/// Per-request state. Wrapped in `Arc<tokio::sync::Mutex<_>>` by Phase 3's
/// `SessionService` so that the `Session<T>` extractor (Phase 4) can mutate `payload`
/// and `mutated` via its async handle methods without requiring a blocking mutex.
///
/// `Debug` is implemented manually (not derived) so the payload bytes never enter a
/// trace log. Consumers whose `T` does not itself implement `Debug` can still use
/// this crate — no `T: Debug` bound leaks.
pub(crate) struct SessionState<T> {
    /// The currently-held typed session payload, or `None` if the request had no cookie,
    /// the cookie was malformed, the cookie was expired, or the handler called
    /// `session.clear()`.
    pub(crate) payload: Option<T>,
    /// The session's `issued_at` timestamp. For continuing sessions this is the value
    /// decoded from the incoming cookie. For brand-new sessions constructed after a
    /// no-cookie request, this field is placeholder-only — `should_rewrite` overrides
    /// it to `now` when computing the candidate plaintext.
    pub(crate) issued_at: SystemTime,
    /// SHA-256 of the layer-1 plaintext (`version || issued_at || payload_json`) decoded
    /// on entry. `None` if no cookie was present on the request. Used by `should_rewrite`
    /// to suppress no-op rewrites — when a mutated candidate plaintext hashes to the
    /// same value, no Set-Cookie is emitted.
    pub(crate) original_plaintext_hash: Option<[u8; 32]>,
    /// Zero-based index of the rotation key that decrypted the cookie, or `None` if no
    /// cookie was present or decryption failed. A non-zero index triggers an auto-migrate
    /// rewrite with the primary key.
    pub(crate) decrypt_key_index: Option<usize>,
    /// Set speculatively by `Session<T>` handle methods that mutate the payload
    /// (`insert`, `take`, `clear`, `modify`). A `true` value does not by itself force
    /// a rewrite — `should_rewrite` still performs the hash-compare.
    pub(crate) mutated: bool,
    /// Forces a rewrite regardless of hash-compare. Set by `from_decrypt` when the
    /// cookie was decrypted with a non-primary key (rotation migration) or was expired
    /// (stale-cleanup delete emission in the decision function). Also set by the sliding
    /// refresh branch of `should_rewrite`.
    pub(crate) needs_rewrite: bool,
}

/// Cookie contents fully decoded on the request path. Phase 3 builds this from the
/// output of `codec::decode_cookie` plus `serde_json::from_slice::<T>` on the returned
/// payload bytes. `plaintext_hash` is SHA-256 of the **layer-1 plaintext bytes**
/// (`version || issued_at || payload_json`), not the ciphertext or the cookie value.
///
/// `Debug` is implemented manually so the `payload` field never renders in trace logs.
pub(crate) struct DecodedCookie<T> {
    pub(crate) payload: T,
    pub(crate) issued_at: SystemTime,
    pub(crate) plaintext_hash: [u8; 32],
    pub(crate) decrypt_key_index: usize,
}

impl<T> std::fmt::Debug for SessionState<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionState")
            .field("payload", &self.payload.as_ref().map(|_| "<redacted>"))
            .field("issued_at", &self.issued_at)
            .field("original_plaintext_hash", &self.original_plaintext_hash.is_some())
            .field("decrypt_key_index", &self.decrypt_key_index)
            .field("mutated", &self.mutated)
            .field("needs_rewrite", &self.needs_rewrite)
            .finish()
    }
}

impl<T> std::fmt::Debug for DecodedCookie<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodedCookie")
            .field("payload", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("plaintext_hash", &"<32 bytes>")
            .field("decrypt_key_index", &self.decrypt_key_index)
            .finish()
    }
}

/// Outcome of `should_rewrite`. Phase 3's `SessionService` response path maps each
/// variant to a concrete `Set-Cookie` header (or the absence thereof).
#[derive(Debug)]
pub(crate) enum RewriteAction {
    /// Do nothing — no `Set-Cookie` header.
    None,
    /// Emit a `Set-Cookie` whose encrypted value is `plaintext` sealed with the primary
    /// key. `issued_at` is already inside `plaintext` and is returned alongside for
    /// diagnostics (Phase 3 tracing may log it).
    Emit { plaintext: Vec<u8>, issued_at: SystemTime },
    /// Emit a cookie-delete: empty value, `Max-Age = 0`, `Expires` in the past, same
    /// `Path`/`Domain` as a regular `Set-Cookie`.
    Delete,
}

impl<T> SessionState<T> {
    /// Build an empty state (no session payload, no prior cookie).
    pub(crate) fn new_empty(now: SystemTime) -> Self {
        Self {
            payload: None,
            issued_at: now,
            original_plaintext_hash: None,
            decrypt_key_index: None,
            mutated: false,
            needs_rewrite: false,
        }
    }

    /// Build state from the Phase-3 request path.
    ///
    /// - `decoded = None` → no cookie was present (or it was malformed / base64-bad /
    ///   AEAD-failed / JSON-bad-for-`T`). Returns an empty state; the response path
    ///   will emit nothing unless the handler creates a new session.
    /// - `decoded = Some(d)` and `d.issued_at + max_age < now` → expired. Returns a
    ///   state with `payload = None`, `original_plaintext_hash = Some(d.plaintext_hash)`
    ///   (so the response path knows a cookie was present to delete), and
    ///   `needs_rewrite = true` per the design plan's decision-table encoding.
    /// - `decoded = Some(d)` and not expired → returns a state with `payload =
    ///   Some(d.payload)`, preserves `issued_at`, stores the hash and key index, and
    ///   sets `needs_rewrite = d.decrypt_key_index != 0` (rotation migration).
    pub(crate) fn from_decrypt(
        decoded: Option<DecodedCookie<T>>,
        max_age: Duration,
        now: SystemTime,
    ) -> Self {
        match decoded {
            None => Self::new_empty(now),
            Some(d) => {
                let expired = match d.issued_at.checked_add(max_age) {
                    Some(expiry) => now > expiry,
                    None => false, // overflow → treat as valid (effectively no expiry)
                };
                if expired {
                    Self {
                        payload: None,
                        issued_at: now, // placeholder; ignored because payload is None
                        original_plaintext_hash: Some(d.plaintext_hash),
                        decrypt_key_index: Some(d.decrypt_key_index),
                        mutated: false,
                        needs_rewrite: true,
                    }
                } else {
                    Self {
                        payload: Some(d.payload),
                        issued_at: d.issued_at,
                        original_plaintext_hash: Some(d.plaintext_hash),
                        decrypt_key_index: Some(d.decrypt_key_index),
                        mutated: false,
                        needs_rewrite: d.decrypt_key_index != 0,
                    }
                }
            }
        }
    }
}

/// SHA-256 of the supplied bytes. Returned as a 32-byte array so it can be stored by
/// value inside `SessionState` without heap allocation.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}
```

**Testing:**

Tests must verify each AC case listed in "Verifies" above. Inline `#[cfg(test)]` module. Every test name (or an adjacent doc comment) must reference the scoped AC identifier, per project convention.

Construct a reusable test helper for building `DecodedCookie`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct UserPayload { id: u64, name: String }

    fn fixed_time(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn decoded(payload: UserPayload, issued_secs: u64, key_idx: usize) -> DecodedCookie<UserPayload> {
        // Build a plausible plaintext-hash; the exact bytes don't matter for state tests.
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let layer1 = envelope::encode_envelope(fixed_time(issued_secs), &payload_json);
        DecodedCookie {
            payload,
            issued_at: fixed_time(issued_secs),
            plaintext_hash: sha256(&layer1),
            decrypt_key_index: key_idx,
        }
    }
}
```

Tests to write:

- **`from_decrypt_no_cookie_produces_empty_state`:** `from_decrypt(None, 24h, now)` → state with all fields in the "no session" configuration (`payload = None`, `original_plaintext_hash = None`, `decrypt_key_index = None`, `mutated = false`, `needs_rewrite = false`).
- **`from_decrypt_valid_cookie_preserves_payload_and_issued_at`:** `from_decrypt(Some(d), 24h, now)` for a `d` issued at `now - 1h`: state has `payload = Some(d.payload)`, `issued_at = d.issued_at`, `original_plaintext_hash = Some(_)`, `decrypt_key_index = Some(0)`, `needs_rewrite = false`.
- **`from_decrypt_fallback_key_sets_needs_rewrite_seshcookie_rs_ac4_3`:** Same as above but `d.decrypt_key_index = 1`. Resulting state has `needs_rewrite = true`. Also test `decrypt_key_index = 2` to confirm any non-zero triggers the flag.
- **`from_decrypt_expired_cookie_sets_delete_markers_seshcookie_rs_ac2_2`:** `d.issued_at = now - 25h`, `max_age = 24h`: state has `payload = None`, `original_plaintext_hash = Some(d.plaintext_hash)` (so the response path will emit delete), `needs_rewrite = true` per the design spec.
- **`from_decrypt_at_expiry_boundary_not_expired`:** `d.issued_at = now - max_age` exactly (`now > issued_at + max_age` is false): state has `payload = Some(_)` (still valid).
- **`from_decrypt_one_second_past_expiry_is_expired_seshcookie_rs_ac2_2`:** `d.issued_at = now - (max_age + 1s)`: state is the expired shape.
- **`from_decrypt_overflow_treated_as_non_expired`:** Construct `d.issued_at = SystemTime::UNIX_EPOCH`, `max_age = Duration::MAX`: `checked_add` returns `None`; state is the valid shape (not expired).

Sha256 helper sanity test (non-AC but covers the helper for 100% line coverage):

- **`sha256_matches_known_test_vector`:** `sha256(b"abc")` equals the well-known SHA-256 test vector `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

Follow project testing patterns. Task-implementor generates actual test code at execution time.

**Verification:**

```bash
cargo build
cargo test --lib state::tests
cargo clippy --all-targets --all-features -- -D warnings
```

Expected: build succeeds, all `state::tests::*` tests pass, clippy clean.

**Commit:** `feat: add SessionState with decrypt-to-state constructor and expiry enforcement`
<!-- END_TASK_1 -->
<!-- END_SUBCOMPONENT_A -->

<!-- START_SUBCOMPONENT_B (tasks 2) -->
<!-- START_TASK_2 -->
### Task 2: should_rewrite decision function (full rewrite decision table)

**Verifies:** seshcookie-rs.AC3.1, seshcookie-rs.AC3.2, seshcookie-rs.AC3.3, seshcookie-rs.AC3.4, seshcookie-rs.AC3.5, seshcookie-rs.AC3.6, seshcookie-rs.AC4.3, seshcookie-rs.AC4.4, seshcookie-rs.AC8.1, seshcookie-rs.AC8.2, seshcookie-rs.AC8.3, seshcookie-rs.AC8.4, seshcookie-rs.AC8.5

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/src/state.rs` — append the `should_rewrite` function and extend the `#[cfg(test)] mod tests { ... }` module with the decision-table tests.

**Implementation:**

Add at the end of `src/state.rs`:

```rust
/// Pure decision: given the current `SessionState` and the time/refresh policy,
/// return what the response path should emit.
///
/// Decision table (checked top-to-bottom):
///
/// 1. `state.payload = None` and `state.original_plaintext_hash = Some(_)`
///    → `Delete`. (Handler called `clear()` on a valid cookie; or the cookie was
///    expired at ingress and `from_decrypt` parked us here; or the cookie decrypted but
///    failed JSON deserialization for `T` — in all cases the browser's copy is stale and
///    must be invalidated.)
///
/// 2. `state.payload = None` and `state.original_plaintext_hash = None`
///    → `None`. (No session on entry, no session on exit — e.g., handler that never
///    touched `Session<T>`, or a `session.clear()` on a request that had no cookie.)
///
/// 3. `state.payload = Some(_)`. Compute a candidate layer-1 plaintext using
///    `effective_issued_at`:
///      - If `state.original_plaintext_hash = None` (brand-new session, no prior
///        cookie), `effective_issued_at = now`.
///      - Otherwise (continuing session), `effective_issued_at = state.issued_at`.
///
///    Then evaluate the sliding-refresh branch:
///      - If `refresh_after = Some(d)` and `now.duration_since(effective_issued_at)
///        > d` and `< max_age`, set `effective_issued_at = now` and mark the refresh
///        as fired.
///
///    Build candidate = `envelope::encode_envelope(effective_issued_at,
///    serde_json::to_vec(&payload))` and hash it.
///
///    Emit iff `state.needs_rewrite || refresh_fired || candidate_hash !=
///    state.original_plaintext_hash`. On emit, carry the `(plaintext, issued_at)` pair.
///
/// Serialization failure (exceptionally rare for well-typed `T`) returns `None` — the
/// safe default; no rewrite is better than a partial one.
pub(crate) fn should_rewrite<T>(
    state: &SessionState<T>,
    max_age: Duration,
    refresh_after: Option<Duration>,
    now: SystemTime,
) -> RewriteAction
where
    T: Serialize,
{
    // Case 1 & 2: no payload. Distinguish by prior-hash presence.
    if state.payload.is_none() {
        return if state.original_plaintext_hash.is_some() {
            RewriteAction::Delete
        } else {
            RewriteAction::None
        };
    }

    // Safe because we just checked `is_none` above.
    let payload = state
        .payload
        .as_ref()
        .expect("state.payload.is_some() verified above");

    let payload_json = match serde_json::to_vec(payload) {
        Ok(v) => v,
        Err(_) => return RewriteAction::None,
    };

    // Base issued_at: new session uses now, continuing session preserves state.issued_at.
    let base_issued_at = if state.original_plaintext_hash.is_none() {
        now
    } else {
        state.issued_at
    };

    // Sliding refresh: fires iff threshold set, elapsed age within (threshold, max_age).
    let mut effective_issued_at = base_issued_at;
    let mut refresh_fired = false;
    if let Some(threshold) = refresh_after {
        if let Ok(age) = now.duration_since(base_issued_at) {
            if age > threshold && age < max_age {
                effective_issued_at = now;
                refresh_fired = true;
            }
        }
    }

    let candidate = envelope::encode_envelope(effective_issued_at, &payload_json);
    let candidate_hash = sha256(&candidate);

    let hash_changed = match state.original_plaintext_hash {
        Some(h) => h != candidate_hash,
        None => true, // new session: always emit
    };

    if state.needs_rewrite || refresh_fired || hash_changed {
        RewriteAction::Emit {
            plaintext: candidate,
            issued_at: effective_issued_at,
        }
    } else {
        RewriteAction::None
    }
}
```

**Key implementation notes for the engineer:**

- `serde_json::to_vec(payload)` is called twice in the full request lifecycle: once at the decision point here, and once again in Phase 3 when sealing the plaintext. This is acceptable — session payloads are small (typically a few hundred bytes) and this function runs at most once per request. We do not attempt to cache across Phase-2/Phase-3 boundaries.
- The comparison `age > threshold && age < max_age` uses strict `<`: at exactly `max_age`, the session is still valid (consistent with the `from_decrypt` boundary convention) but refresh won't fire at exactly the threshold (refresh requires strictly greater age).
- When `refresh_fired` is true on an otherwise-unchanged session, we still build a fresh candidate plaintext using the bumped `effective_issued_at`. The candidate's hash will differ from `original_plaintext_hash`, but the `refresh_fired` flag forces emission regardless (belt-and-suspenders — the test suite explicitly covers both routes).

**Testing:**

Extend the `#[cfg(test)] mod tests` in `src/state.rs`. Tests must verify each AC case listed in "Verifies" above.

One-line helper to construct a state with a fully-consistent `original_plaintext_hash` for a given payload and `issued_at`:

```rust
fn state_from_valid_cookie(
    payload: UserPayload,
    issued_secs: u64,
    key_idx: usize,
    max_age: Duration,
    now: SystemTime,
) -> SessionState<UserPayload> {
    SessionState::from_decrypt(Some(decoded(payload, issued_secs, key_idx)), max_age, now)
}
```

Test cases:

- **`should_rewrite_read_only_emits_none_seshcookie_rs_ac3_1`:** Build a state from a valid cookie (no mutation by handler, hash intact). `should_rewrite(&state, 24h, None, now)` → `RewriteAction::None`.
- **`should_rewrite_insert_same_value_suppressed_by_hash_seshcookie_rs_ac3_2`:** Build a state from a valid cookie with `payload = Some(p)`. Simulate `insert(p)` by setting `state.mutated = true` and leaving `payload` unchanged. Hash of candidate equals `original_plaintext_hash`. Result: `RewriteAction::None`.
- **`should_rewrite_insert_different_value_emits_seshcookie_rs_ac3_3`:** Same as above but replace `state.payload = Some(p2)` where `p2 != p`. Hash differs. Result: `RewriteAction::Emit { plaintext, issued_at }` where `issued_at == original_issued_at` (preserved — no refresh triggered), and the emitted plaintext decodes back to `p2` (verify by calling `envelope::decode_envelope(&plaintext)` and `serde_json::from_slice::<UserPayload>`).
- **`should_rewrite_modify_no_op_suppressed_by_hash_seshcookie_rs_ac3_4`:** State from valid cookie with `payload = Some(p)`. Set `state.mutated = true` (simulating `modify` was called) but `payload` unchanged. Result: `RewriteAction::None`.
- **`should_rewrite_clear_on_valid_cookie_returns_delete_seshcookie_rs_ac3_5`:** State from valid cookie, then simulate `clear()` by setting `state.payload = None`, `state.mutated = true`. `original_plaintext_hash` is still `Some(_)`. Result: `RewriteAction::Delete`.
- **`should_rewrite_clear_on_no_cookie_returns_none_seshcookie_rs_ac3_6`:** State from `from_decrypt(None, ..)`. Simulate `clear()` by setting `state.mutated = true` (no-op since payload already None). Result: `RewriteAction::None`.
- **`should_rewrite_rotation_emits_with_preserved_issued_at_seshcookie_rs_ac4_3_ac4_4`:** State from valid cookie with `decrypt_key_index = 2` (so `from_decrypt` sets `needs_rewrite = true`). Payload unchanged, hash matches. Result: `RewriteAction::Emit { plaintext, issued_at }` where `issued_at == original_issued_at` (preserved — no refresh triggered, rotation alone does not extend lifetime). Decoding the emitted `plaintext` must yield the same `issued_at` and the same payload bytes.
- **`should_rewrite_refresh_none_no_emission_at_23h_seshcookie_rs_ac8_1`:** State from valid cookie issued `now - 23h`, `max_age = 24h`, `refresh_after = None`. No mutation. Result: `RewriteAction::None`.
- **`should_rewrite_refresh_within_window_no_emission_seshcookie_rs_ac8_2`:** State from valid cookie issued `now - 30min`, `max_age = 24h`, `refresh_after = Some(1h)`. No mutation. Result: `RewriteAction::None`.
- **`should_rewrite_refresh_threshold_exceeded_emits_bumped_issued_at_seshcookie_rs_ac8_3`:** State from valid cookie issued `now - 2h`, `max_age = 24h`, `refresh_after = Some(1h)`. No mutation. Result: `RewriteAction::Emit { plaintext, issued_at: now }`. Decoding the emitted `plaintext` must yield `issued_at = now`, unchanged payload.
- **`should_rewrite_refresh_plus_rotation_emits_bumped_issued_at_seshcookie_rs_ac8_4`:** State from valid cookie issued `now - 2h`, `decrypt_key_index = 1` (rotation), `max_age = 24h`, `refresh_after = Some(1h)`. Result: `RewriteAction::Emit { plaintext, issued_at: now }`. The single emitted action carries both the refresh bump (issued_at = now) and the rotation marker (`needs_rewrite` was already true from `from_decrypt`; `refresh_fired` is also true). Phase 3's service will re-encrypt with primary on Emit, completing the rotation migration.
- **`should_rewrite_25h_old_with_refresh_returns_delete_seshcookie_rs_ac8_5`:** State from `from_decrypt(Some(d), 24h, now)` where `d.issued_at = now - 25h`. `from_decrypt` already sets `payload = None`, `original_plaintext_hash = Some(_)`, `needs_rewrite = true` (expired path). `should_rewrite(&state, 24h, Some(1h), now)` → `RewriteAction::Delete`. The expired branch of `from_decrypt` takes precedence over refresh — confirming AC8.5's "rejected as expired, not refreshed" semantic.
- **`should_rewrite_new_session_from_insert_emits_with_now_issued_at`:** Start from `from_decrypt(None, 24h, now)` → empty state. Handler calls `insert(p)` — simulate by setting `state.payload = Some(p)`, `state.mutated = true`. `original_plaintext_hash` is still `None`. Result: `RewriteAction::Emit { plaintext, issued_at: now }`. Emitted plaintext decodes to `(now, payload_json)`.

Follow project testing patterns. Every test function name (or an adjacent doc comment) must reference its AC identifier where applicable.

**Verification:**

```bash
cargo build
cargo test --lib state::
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Expected: all state tests pass, clippy clean, fmt clean. The whole crate compiles cleanly.

For line-coverage spot-check (Phase 5 enforces ≥ 95%):

```bash
cargo llvm-cov --lib -- state::
```

Expected: state.rs line coverage is effectively 100% — every branch of `from_decrypt` and `should_rewrite` is exercised.

**Commit:** `feat: add should_rewrite decision engine with hash-compare, rotation, and sliding refresh`
<!-- END_TASK_2 -->
<!-- END_SUBCOMPONENT_B -->

---

## Phase 2 completion checklist

- [ ] `cargo build` succeeds.
- [ ] `cargo test --lib state::` — all tests pass, including every decision-table row.
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` is clean.
- [ ] `cargo fmt --check` is clean.
- [ ] Every AC identifier in the coverage header appears in at least one test name or doc comment (grep `seshcookie-rs.AC` under `src/state.rs`).
- [ ] `should_rewrite` has no reads of wall-clock time; tests thread a fixed `now` in.
- [ ] The decision table's eight logical rows each map to at least one test:
  1. payload=None + hash=Some → Delete
  2. payload=None + hash=None → None
  3. payload=Some + mutated + hash differs → Emit (issued_at preserved)
  4. payload=Some + mutated + hash same → None (hash-compare suppression)
  5. payload=Some + needs_rewrite (rotation) + hash same → Emit (issued_at preserved)
  6. payload=Some + refresh fires → Emit (issued_at bumped)
  7. payload=Some + refresh + rotation simultaneously → Emit (issued_at bumped)
  8. payload=Some (new session, no prior cookie) + insert → Emit (issued_at = now)

When all boxes check, Phase 2 is done and Phase 3 can begin.
