//! Per-request session state plus the pure decision function that the Tower
//! service (Phase 3) calls on the response path to decide whether to emit,
//! delete, or skip the `Set-Cookie` header.
//!
//! pattern: Functional Core
//!
//! This module is part of the Functional Core: every public function is
//! synchronous, takes the current time as an explicit `now: SystemTime`
//! parameter, and produces deterministic output from its inputs alone — no
//! wall-clock reads, no I/O, no randomness. Phase 3's `SessionService` (the
//! Imperative Shell) supplies `now`, calls these functions, and is responsible
//! for any HTTP-level side effects.

use std::time::{Duration, SystemTime};

/// Per-request state. Wrapped in `Arc<tokio::sync::Mutex<_>>` by Phase 3's
/// `SessionService` so that the `Session<T>` extractor (Phase 4) can mutate
/// `payload` and `mutated` via its async handle methods without requiring a
/// blocking mutex.
///
/// `Debug` is implemented manually (not derived) so the payload bytes never
/// enter a trace log. Consumers whose `T` does not itself implement `Debug`
/// can still use this crate — no `T: Debug` bound leaks.
#[allow(dead_code)] // Wired into the non-test compile graph by Phase 3's `SessionService`.
pub(crate) struct SessionState<T> {
    /// The currently-held typed session payload, or `None` if the request had
    /// no cookie, the cookie was malformed, the cookie was expired, or the
    /// handler called `session.clear()`.
    pub(crate) payload: Option<T>,
    /// The session's `issued_at` timestamp. For continuing sessions this is
    /// the value decoded from the incoming cookie. For brand-new sessions
    /// constructed after a no-cookie request, this field is placeholder-only
    /// — `should_rewrite` overrides it to `now` when computing the candidate
    /// plaintext.
    pub(crate) issued_at: SystemTime,
    /// SHA-256 of the layer-1 plaintext (`version || issued_at || payload_json`)
    /// decoded on entry. `None` if no cookie was present on the request. Used
    /// by `should_rewrite` to suppress no-op rewrites — when a mutated
    /// candidate plaintext hashes to the same value, no `Set-Cookie` is
    /// emitted.
    pub(crate) original_plaintext_hash: Option<[u8; 32]>,
    /// Zero-based index of the rotation key that decrypted the cookie, or
    /// `None` if no cookie was present or decryption failed. A non-zero index
    /// triggers an auto-migrate rewrite with the primary key.
    pub(crate) decrypt_key_index: Option<usize>,
    /// Set speculatively by `Session<T>` handle methods that mutate the
    /// payload (`insert`, `take`, `clear`, `modify`). A `true` value does not
    /// by itself force a rewrite — `should_rewrite` still performs the
    /// hash-compare.
    pub(crate) mutated: bool,
    /// Forces a rewrite regardless of hash-compare. Set by `from_decrypt`
    /// when the cookie was decrypted with a non-primary key (rotation
    /// migration) or was expired (stale-cleanup delete emission in the
    /// decision function). Also set by the sliding-refresh branch of
    /// `should_rewrite` (added in Task 2).
    pub(crate) needs_rewrite: bool,
}

/// Cookie contents fully decoded on the request path. Phase 3 builds this
/// from the output of `codec::decode_cookie` plus
/// `serde_json::from_slice::<T>` on the returned payload bytes.
/// `plaintext_hash` is SHA-256 of the **layer-1 plaintext bytes** (`version
/// || issued_at || payload_json`), not the ciphertext or the cookie value.
///
/// `Debug` is implemented manually so the `payload` field never renders in
/// trace logs.
#[allow(dead_code)] // Wired into the non-test compile graph by Phase 3's `SessionService`.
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
            .field(
                "original_plaintext_hash",
                &self.original_plaintext_hash.is_some(),
            )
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

/// Outcome of `should_rewrite` (added in Task 2). Phase 3's `SessionService`
/// response path maps each variant to a concrete `Set-Cookie` header (or the
/// absence thereof).
#[allow(dead_code)] // Variants are constructed by `should_rewrite` in Task 2.
#[derive(Debug)]
pub(crate) enum RewriteAction {
    /// Do nothing — no `Set-Cookie` header.
    None,
    /// Emit a `Set-Cookie` whose encrypted value is `plaintext` sealed with
    /// the primary key. `issued_at` is already inside `plaintext` and is
    /// returned alongside for diagnostics (Phase 3 tracing may log it).
    Emit {
        plaintext: Vec<u8>,
        issued_at: SystemTime,
    },
    /// Emit a cookie-delete: empty value, `Max-Age = 0`, `Expires` in the
    /// past, same `Path`/`Domain` as a regular `Set-Cookie`.
    Delete,
}

impl<T> SessionState<T> {
    /// Build an empty state (no session payload, no prior cookie). The
    /// `issued_at` field carries `now` as a placeholder; the decision
    /// function (Task 2) will substitute its own `now` when computing the
    /// candidate plaintext for a brand-new session.
    #[allow(dead_code)] // Wired into the non-test compile graph by Phase 3's request path.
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
    /// - `decoded = None` → no cookie was present (or it was malformed /
    ///   base64-bad / AEAD-failed / JSON-bad-for-`T`). Returns an empty
    ///   state; the response path will emit nothing unless the handler
    ///   creates a new session.
    /// - `decoded = Some(d)` and `d.issued_at + max_age < now` → expired.
    ///   Returns a state with `payload = None`, `original_plaintext_hash =
    ///   Some(d.plaintext_hash)` (so the response path knows a cookie was
    ///   present to delete), and `needs_rewrite = true` per the design plan's
    ///   decision-table encoding.
    /// - `decoded = Some(d)` and not expired → returns a state with
    ///   `payload = Some(d.payload)`, preserves `issued_at`, stores the hash
    ///   and key index, and sets `needs_rewrite = d.decrypt_key_index != 0`
    ///   (rotation migration).
    ///
    /// The expiry check uses `checked_add` on the issued-at timestamp so that
    /// a `max_age` so large it would overflow `SystemTime` is treated as
    /// "effectively no expiry" (no panic, no premature rejection).
    #[allow(dead_code)] // Wired into the non-test compile graph by Phase 3's request path.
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
                    None => false,
                };
                if expired {
                    Self {
                        // payload is dropped; an expired cookie cannot be
                        // surfaced to the handler. The response path will
                        // emit a delete to clean up the stale browser cookie.
                        payload: None,
                        issued_at: now,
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
                        // Any non-primary key triggers an auto-migrate
                        // rewrite (handled in Task 2's `should_rewrite`).
                        needs_rewrite: d.decrypt_key_index != 0,
                    }
                }
            }
        }
    }
}

/// SHA-256 of the supplied bytes. Returned as a 32-byte array so it can be
/// stored by value inside `SessionState` without heap allocation.
#[allow(dead_code)] // Wired into the non-test compile graph by Phase 3 and Task 2.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope;

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct UserPayload {
        id: u64,
        name: String,
    }

    fn fixed_time(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    /// Build a `DecodedCookie` whose `plaintext_hash` is a real SHA-256 of
    /// the layer-1 plaintext bytes, so tests that compare hashes exercise
    /// the production hashing path.
    fn decoded(
        payload: UserPayload,
        issued_secs: u64,
        key_idx: usize,
    ) -> DecodedCookie<UserPayload> {
        let payload_json = serde_json::to_vec(&payload).expect("UserPayload serializes cleanly");
        let layer1 = envelope::encode_envelope(fixed_time(issued_secs), &payload_json);
        DecodedCookie {
            payload,
            issued_at: fixed_time(issued_secs),
            plaintext_hash: sha256(&layer1),
            decrypt_key_index: key_idx,
        }
    }

    fn sample_payload() -> UserPayload {
        UserPayload {
            id: 42,
            name: "alice".into(),
        }
    }

    const DAY: Duration = Duration::from_secs(24 * 3_600);

    // --- new_empty -----------------------------------------------------------

    /// `new_empty` produces a state in the "no session" configuration: no
    /// payload, no prior hash, no decrypt index, neither flag set.
    #[test]
    fn new_empty_has_all_fields_in_no_session_configuration() {
        let now = fixed_time(1_000_000);
        let state: SessionState<UserPayload> = SessionState::new_empty(now);

        assert!(state.payload.is_none());
        assert_eq!(state.issued_at, now);
        assert!(state.original_plaintext_hash.is_none());
        assert!(state.decrypt_key_index.is_none());
        assert!(!state.mutated);
        assert!(!state.needs_rewrite);
    }

    // --- from_decrypt: no cookie --------------------------------------------

    /// `from_decrypt(None, _, now)` returns the same shape as `new_empty(now)`.
    /// No cookie on entry → no session on exit, with the decision-function
    /// "no rewrite" markers cleared.
    #[test]
    fn from_decrypt_no_cookie_produces_empty_state() {
        let now = fixed_time(1_000_000);
        let state: SessionState<UserPayload> = SessionState::from_decrypt(None, DAY, now);

        assert!(state.payload.is_none());
        assert_eq!(state.issued_at, now);
        assert!(state.original_plaintext_hash.is_none());
        assert!(state.decrypt_key_index.is_none());
        assert!(!state.mutated);
        assert!(!state.needs_rewrite);
    }

    // --- from_decrypt: valid cookie -----------------------------------------

    /// A non-expired cookie decrypted under the primary key (`index = 0`)
    /// preserves the payload and `issued_at`, records the plaintext hash
    /// and key index, and leaves `needs_rewrite = false` — there is nothing
    /// for the response path to emit unless the handler mutates.
    #[test]
    fn from_decrypt_valid_cookie_preserves_payload_and_issued_at() {
        let now = fixed_time(1_000_000);
        let issued_secs = 1_000_000 - 3_600; // now - 1h
        let payload = sample_payload();
        let d = decoded(payload.clone(), issued_secs, 0);
        let expected_hash = d.plaintext_hash;

        let state = SessionState::from_decrypt(Some(d), DAY, now);

        assert_eq!(state.payload, Some(payload));
        assert_eq!(state.issued_at, fixed_time(issued_secs));
        assert_eq!(state.original_plaintext_hash, Some(expected_hash));
        assert_eq!(state.decrypt_key_index, Some(0));
        assert!(!state.mutated);
        assert!(!state.needs_rewrite);
    }

    // --- from_decrypt: rotation flag (AC4.3) --------------------------------

    /// seshcookie-rs.AC4.3 (state-machine portion): when the cookie was
    /// decrypted under a non-primary fallback key (`index != 0`),
    /// `from_decrypt` flips `needs_rewrite = true` so the response path can
    /// auto-migrate to the primary. Both index 1 and index 2 must trigger.
    #[test]
    fn from_decrypt_fallback_key_sets_needs_rewrite_seshcookie_rs_ac4_3() {
        let now = fixed_time(1_000_000);
        let issued_secs = 1_000_000 - 3_600; // now - 1h
        let payload = sample_payload();

        for idx in [1usize, 2] {
            let d = decoded(payload.clone(), issued_secs, idx);
            let state = SessionState::from_decrypt(Some(d), DAY, now);

            assert_eq!(
                state.payload,
                Some(payload.clone()),
                "fallback decrypt must still surface the payload (idx {idx})"
            );
            assert_eq!(
                state.decrypt_key_index,
                Some(idx),
                "fallback index must be recorded (idx {idx})"
            );
            assert!(
                state.needs_rewrite,
                "non-primary index {idx} must set needs_rewrite"
            );
            assert!(
                !state.mutated,
                "from_decrypt must not pre-set the handler-mutation flag"
            );
        }
    }

    // --- from_decrypt: expiry (AC2.2) ---------------------------------------

    /// seshcookie-rs.AC2.2 (state-machine portion): a cookie whose
    /// `issued_at` is older than `now - max_age` is rejected. The state
    /// surfaces no payload, but it does record the original plaintext hash
    /// so the response path knows a cookie was present and can emit a
    /// delete. `needs_rewrite` is forced on for the same reason.
    #[test]
    fn from_decrypt_expired_cookie_sets_delete_markers_seshcookie_rs_ac2_2() {
        let now = fixed_time(1_000_000);
        // 25h old, max_age = 24h → strictly expired.
        let issued_secs = 1_000_000 - 25 * 3_600;
        let d = decoded(sample_payload(), issued_secs, 0);
        let expected_hash = d.plaintext_hash;
        let expected_idx = d.decrypt_key_index;

        let state = SessionState::from_decrypt(Some(d), DAY, now);

        assert!(
            state.payload.is_none(),
            "expired cookie must not surface payload"
        );
        assert_eq!(
            state.original_plaintext_hash,
            Some(expected_hash),
            "expired cookie must record original hash for the delete path"
        );
        assert_eq!(
            state.decrypt_key_index,
            Some(expected_idx),
            "expired cookie must record the index that decrypted it"
        );
        assert!(
            state.needs_rewrite,
            "expired cookie must force a rewrite (delete emission)"
        );
    }

    /// Boundary condition: a cookie at exactly `now - max_age` is *not*
    /// expired. The check uses `now > issued_at + max_age` (strict greater
    /// than), so equality is still valid — consistent with the design plan's
    /// "valid through T + max_age" wording.
    #[test]
    fn from_decrypt_at_expiry_boundary_not_expired() {
        let now = fixed_time(1_000_000);
        // Exactly max_age old — boundary is inclusive.
        let issued_secs = 1_000_000 - 24 * 3_600;
        let payload = sample_payload();
        let d = decoded(payload.clone(), issued_secs, 0);

        let state = SessionState::from_decrypt(Some(d), DAY, now);

        assert_eq!(state.payload, Some(payload));
        assert!(!state.needs_rewrite);
    }

    /// seshcookie-rs.AC2.2 (state-machine portion): one second past the
    /// boundary tips the cookie into the expired branch.
    #[test]
    fn from_decrypt_one_second_past_expiry_is_expired_seshcookie_rs_ac2_2() {
        let now = fixed_time(1_000_000);
        // max_age + 1s old → strictly expired.
        let issued_secs = 1_000_000 - (24 * 3_600 + 1);
        let d = decoded(sample_payload(), issued_secs, 0);

        let state = SessionState::from_decrypt(Some(d), DAY, now);

        assert!(state.payload.is_none());
        assert!(state.needs_rewrite);
    }

    /// `Duration::MAX` saturates `SystemTime::checked_add` for any non-epoch
    /// `issued_at`. The implementation falls back to "not expired" rather
    /// than panicking, so a configuration with an absurdly large `max_age`
    /// behaves as "effectively no expiry" instead of bricking every session.
    #[test]
    fn from_decrypt_overflow_treated_as_non_expired() {
        let now = fixed_time(1_000_000);
        let issued_secs = 1; // anywhere finite
        let payload = sample_payload();
        let d = decoded(payload.clone(), issued_secs, 0);

        let state = SessionState::from_decrypt(Some(d), Duration::MAX, now);

        assert_eq!(state.payload, Some(payload));
        assert!(!state.needs_rewrite);
    }

    // --- sha256 helper -------------------------------------------------------

    /// Spot-check the helper against the canonical NIST SHA-256 test vector
    /// for the input "abc". This pins the hashing behavior we rely on for
    /// the `original_plaintext_hash` field.
    #[test]
    fn sha256_matches_known_test_vector() {
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(sha256(b"abc"), expected);
    }

    /// `SessionState` must implement `Debug` even when its payload type does
    /// not. The output never embeds the payload bytes — only the redaction
    /// marker — so trace logs cannot leak session contents.
    #[test]
    fn session_state_debug_redacts_payload_and_does_not_require_t_debug() {
        // A type explicitly without `Debug`. If the redaction path leaked the
        // payload through `T: Debug`, this test would not compile.
        struct NoDebugPayload(#[allow(dead_code)] u32);

        let now = fixed_time(1_000_000);
        let state: SessionState<NoDebugPayload> = SessionState {
            payload: Some(NoDebugPayload(7)),
            issued_at: now,
            original_plaintext_hash: Some([0u8; 32]),
            decrypt_key_index: Some(0),
            mutated: true,
            needs_rewrite: false,
        };

        let s = format!("{state:?}");
        assert!(
            s.contains("<redacted>"),
            "Debug output should redact payload bytes: {s}"
        );
        assert!(
            !s.contains('7'),
            "payload value must not appear in Debug output: {s}"
        );
    }

    /// `DecodedCookie` similarly redacts its payload from `Debug` output.
    #[test]
    fn decoded_cookie_debug_redacts_payload() {
        struct NoDebugPayload(#[allow(dead_code)] u32);

        let cookie = DecodedCookie {
            payload: NoDebugPayload(99),
            issued_at: fixed_time(1_000_000),
            plaintext_hash: [0u8; 32],
            decrypt_key_index: 1,
        };

        let s = format!("{cookie:?}");
        assert!(
            s.contains("<redacted>"),
            "Debug output should redact payload: {s}"
        );
        assert!(
            !s.contains("99"),
            "payload value must not appear in Debug output: {s}"
        );
    }
}
