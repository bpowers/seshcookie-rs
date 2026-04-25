# seshcookie-rs Test Requirements

Every acceptance criterion (AC1.1 through AC10.7) is mapped below. Each entry records:
- Full AC identifier and the literal AC text from the design plan.
- Test type: unit / integration / doc / human.
- For automated tests: expected test file path (even if the file doesn't exist yet, the path must be deterministic per the implementation plan).
- For human verification: the rationale for why automation isn't possible, and the verification procedure.

## AC1: Encrypt/decrypt round-trip

### AC1.1 Success: A payload inserted via `session.insert(t).await` on one request is readable via `session.get().await == Some(t.clone())` on a subsequent request replaying the cookie, for any `T: Serialize + DeserializeOwned + Clone + PartialEq`.
- **Test type:** unit (codec-level) + integration (HTTP-level) + integration (axum-level)
- **Test file(s):**
  - `src/codec.rs` under `#[cfg(test)] mod tests` — codec round-trip (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` — HTTP-level write-then-read round-trip through a Tower `service_fn` (Phase 3 Task 4)
  - `tests/axum_integration.rs` — axum login/me round-trip through `Router::oneshot` (Phase 4 Task 4)
- **Test name(s):**
  - `http_level_encrypt_decrypt_roundtrip_seshcookie_rs_ac1_1` (Phase 3)
  - `axum_handler_with_layer_extracts_successfully_seshcookie_rs_ac5_1` (Phase 4; doubles as a full AC1.1 round-trip)
  - Phase 1 codec-level round-trip test exercising `TestPayload` (inline in `src/codec.rs`)
- **Covered by phase task:** Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics); Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

### AC1.2 Success: Round-trip preserves complex shapes: structs with nested types, `Vec<_>` fields, `Option<_>` fields, enum variants.
- **Test type:** unit (codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/codec.rs` under `#[cfg(test)] mod tests` — uses `TestPayload` with `Inner`, `Vec<Role>`, `Option<Inner>`, and the `Role` enum (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `http_level_complex_payload_roundtrip_seshcookie_rs_ac1_2` (Phase 3)
  - Inline codec test exercising `TestPayload { user_id, email: Option<String>, roles: Vec<Role>, nested: Option<Inner> }` (Phase 1)
- **Covered by phase task:** Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC1.3 Edge: A payload serializing to 3.5 KB of JSON round-trips correctly and produces a cookie value under the 4 KB browser cap.
- **Test type:** unit (codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/codec.rs` under `#[cfg(test)] mod tests` (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `http_level_35kb_payload_cookie_under_4kb_seshcookie_rs_ac1_3` (Phase 3)
  - Inline codec test constructing a ~3.5 KB payload (e.g., `roles: vec![Role::Member(n); 420]`) and asserting `cookie.len() < 4096` (Phase 1)
- **Covered by phase task:** Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC1.4 Failure: A single-byte flip anywhere in ciphertext, tag, or nonce causes AEAD authentication failure; handler sees `None`; no panic propagates.
- **Test type:** unit (AEAD-level + codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/aead.rs` under `#[cfg(test)] mod tests` — byte-by-byte tamper loop over the sealed `nonce || ciphertext || tag` (Phase 1 Task 3)
  - `src/codec.rs` under `#[cfg(test)] mod tests` — analogous tamper loop over the base64-decoded cookie bytes (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `http_level_tampered_cookie_handler_sees_none_seshcookie_rs_ac1_4` (Phase 3)
  - AEAD-level byte-flip loop test (Phase 1 Task 3)
  - Codec-level byte-flip loop test (Phase 1 Task 5)
- **Covered by phase task:** Phase 1 Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt); Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

## AC2: Server-side expiry

### AC2.1 Success: A session issued at time T is still valid at `T + max_age - 1s`.
- **Test type:** unit (envelope-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/envelope.rs` under `#[cfg(test)] mod tests` — `issued_at` exact round-trip verification (Phase 1 Task 4)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` — HTTP-level service call with injected clock at `T + max_age - 1s` (Phase 3 Task 4)
- **Test name(s):**
  - `http_level_session_valid_up_to_max_age_minus_1s_seshcookie_rs_ac2_1` (Phase 3)
- **Covered by phase task:** Phase 1 Task 4: Envelope codec (layer-1 plaintext format); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC2.2 Failure: The same session is rejected at `T + max_age + 1s`; handler sees `None`; response emits a cookie-delete `Set-Cookie` to clean up the browser's stale cookie.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` — `from_decrypt` expired-cookie branch (Phase 2 Task 1)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `from_decrypt_expired_cookie_sets_delete_markers_seshcookie_rs_ac2_2` (Phase 2)
  - `from_decrypt_one_second_past_expiry_is_expired_seshcookie_rs_ac2_2` (Phase 2)
  - `http_level_session_expires_at_max_age_plus_1s_seshcookie_rs_ac2_2` (Phase 3)
- **Covered by phase task:** Phase 2 Task 1: SessionState types and from_decrypt constructor; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC2.3 Edge: `issued_at` is inside the authenticated plaintext — tampering corrupts the AEAD tag and is rejected.
- **Test type:** unit (AEAD-level)
- **Test file(s):**
  - `src/aead.rs` under `#[cfg(test)] mod tests` (Phase 1 Task 3)
- **Test name(s):**
  - Targeted bit-flip test inside the `issued_at` byte range (bytes 1..9 of the layer-1 plaintext) — part of the AEAD tamper-detection suite; name includes `seshcookie_rs_ac2_3`
- **Covered by phase task:** Phase 1 Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt)
- **Automation confidence:** High

### AC2.4 Edge: A browser-supplied cookie with a longer-than-configured `Max-Age` attribute does not extend server-side validity.
- **Test type:** integration (HTTP-level)
- **Test file(s):**
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `http_level_browser_long_max_age_does_not_extend_seshcookie_rs_ac2_4`
- **Covered by phase task:** Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High (the property follows structurally — seshcookie never reads the browser-facing `Max-Age`; the test asserts the parsed request-side `Cookie` has `max_age() == None` and that the AC2.1/AC2.2 pair enforces the server-side timer)

## AC3: Cookie rewrite discipline (no-churn)

### AC3.1 Success: A read-only handler (only `session.get().await`) emits zero `Set-Cookie` headers.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_read_only_emits_none_seshcookie_rs_ac3_1` (Phase 2)
  - `http_level_read_only_handler_emits_zero_set_cookie_seshcookie_rs_ac3_1` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC3.2 Success: `session.insert(same_value).await` emits zero `Set-Cookie` headers (hash-compare suppression).
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_insert_same_value_suppressed_by_hash_seshcookie_rs_ac3_2` (Phase 2)
  - `http_level_insert_same_value_suppressed_seshcookie_rs_ac3_2` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC3.3 Success: `session.insert(different_value).await` emits exactly one `Set-Cookie` with the new encrypted payload.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_insert_different_value_emits_seshcookie_rs_ac3_3` (Phase 2)
  - `http_level_insert_different_value_emits_one_set_cookie_seshcookie_rs_ac3_3` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC3.4 Success: `session.modify(|_|()).await` (no-op closure) emits zero `Set-Cookie` headers.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_modify_no_op_suppressed_by_hash_seshcookie_rs_ac3_4` (Phase 2)
  - `http_level_modify_noop_emits_zero_seshcookie_rs_ac3_4` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC3.5 Success: `session.clear().await` on a request with a valid cookie emits exactly one `Set-Cookie` with empty value, `Max-Age=0`, `Expires` in the past; same `Path`/`Domain` as the set.
- **Test type:** unit (state-machine) + unit (cookie-builder) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod tests` — `build_delete_cookie` attributes (Phase 3 Task 3)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_clear_on_valid_cookie_returns_delete_seshcookie_rs_ac3_5` (Phase 2)
  - `http_level_clear_on_valid_cookie_emits_delete_seshcookie_rs_ac3_5` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 3: SessionLayer, SessionService, request/response path; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC3.6 Edge: `session.clear().await` on a request without a session cookie emits zero `Set-Cookie` headers.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_clear_on_no_cookie_returns_none_seshcookie_rs_ac3_6` (Phase 2)
  - `http_level_clear_on_no_cookie_emits_zero_seshcookie_rs_ac3_6` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

## AC4: Multi-key rotation

### AC4.1 Success: A cookie encrypted under primary P decrypts via `SessionKeys::new(P)`; `decrypt_key_index = 0`; no rewrite.
- **Test type:** unit (AEAD-level + codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/aead.rs` under `#[cfg(test)] mod tests` — `try_decrypt(&[K], sealed) -> Some(_, 0)` (Phase 1 Task 3)
  - `src/codec.rs` under `#[cfg(test)] mod tests` — end-to-end single-key round-trip returning `idx == 0` (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `http_level_primary_decrypt_no_emission_seshcookie_rs_ac4_1` (Phase 3)
  - Inline codec single-key round-trip test asserting `idx == 0` (Phase 1)
- **Covered by phase task:** Phase 1 Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt); Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC4.2 Success: A cookie encrypted under old key O decrypts via `SessionKeys::new(P).with_fallback(O)`; handler sees the payload.
- **Test type:** unit (AEAD-level + codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/aead.rs` under `#[cfg(test)] mod tests` — `try_decrypt(&[P, O], sealed_with_O) -> Some(_, 1)` (Phase 1 Task 3)
  - `src/codec.rs` under `#[cfg(test)] mod tests` — fallback-key round-trip (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `http_level_fallback_decrypt_emits_primary_encryption_seshcookie_rs_ac4_2_ac4_3` (Phase 3)
  - Inline codec fallback-key test (Phase 1)
- **Covered by phase task:** Phase 1 Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt); Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC4.3 Success: The fallback-decrypt path emits exactly one `Set-Cookie` encrypted with primary P; subsequent requests decrypt at index 0.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` — `from_decrypt_fallback_key_sets_needs_rewrite_seshcookie_rs_ac4_3` (Phase 2 Task 1) and `should_rewrite_rotation_emits_with_preserved_issued_at_seshcookie_rs_ac4_3_ac4_4` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `from_decrypt_fallback_key_sets_needs_rewrite_seshcookie_rs_ac4_3` (Phase 2 Task 1)
  - `should_rewrite_rotation_emits_with_preserved_issued_at_seshcookie_rs_ac4_3_ac4_4` (Phase 2 Task 2)
  - `http_level_fallback_decrypt_emits_primary_encryption_seshcookie_rs_ac4_2_ac4_3` (Phase 3 Task 4)
- **Covered by phase task:** Phase 2 Task 1: SessionState types and from_decrypt constructor; Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC4.4 Success: Rotation-triggered rewrite preserves the original `issued_at` (no session-lifetime extension).
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_rotation_emits_with_preserved_issued_at_seshcookie_rs_ac4_3_ac4_4` (Phase 2)
  - `http_level_rotation_emit_preserves_issued_at_seshcookie_rs_ac4_4` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC4.5 Failure: A cookie under an unknown key → handler sees `None`; no panic; response emits a cookie-delete.
- **Test type:** unit (AEAD-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/aead.rs` under `#[cfg(test)] mod tests` — `try_decrypt(&[P, O], sealed_with_X) -> None` (Phase 1 Task 3)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - Inline AEAD test asserting `None` with `matches!` (no `unwrap`) for unknown-key decryption (Phase 1 Task 3)
  - `http_level_unknown_key_returns_none_and_emits_delete_seshcookie_rs_ac4_5` (Phase 3)
- **Covered by phase task:** Phase 1 Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC4.6 Edge: With `SessionKeys::new(P).with_fallbacks([O1, O2])`, a cookie encrypted under O2 still decrypts (order within fallbacks doesn't prevent match).
- **Test type:** unit (AEAD-level + codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/aead.rs` under `#[cfg(test)] mod tests` — `try_decrypt(&[P, O1, O2], sealed_with_O2) -> Some(_, 2)` (Phase 1 Task 3)
  - `src/codec.rs` under `#[cfg(test)] mod tests` — three-key rotation round-trip (Phase 1 Task 5; also covered by the `prop_roundtrip_under_any_rotation_order` proptest)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - Inline AEAD three-key test (Phase 1 Task 3)
  - Codec three-key test + `prop_roundtrip_under_any_rotation_order` (Phase 1 Task 5)
  - `http_level_ordered_fallbacks_seshcookie_rs_ac4_6` (Phase 3)
- **Covered by phase task:** Phase 1 Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt); Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

## AC5: Axum extractor

### AC5.1 Success: A handler declaring `session: Session<T>` receives a working handle when `SessionLayer<T>` is mounted.
- **Test type:** unit (extractor-level) + integration (axum-level)
- **Test file(s):**
  - `src/extract.rs` under `#[cfg(test)] mod tests` — `FromRequestParts` success against pre-populated `Parts` (Phase 4 Task 3)
  - `tests/axum_integration.rs` — full axum round-trip (Phase 4 Task 4)
- **Test name(s):**
  - Inline extractor test asserting `Ok(session)` with prepopulated extension, including AC5.1 in the name or doc comment (Phase 4 Task 3)
  - `axum_handler_with_layer_extracts_successfully_seshcookie_rs_ac5_1` (Phase 4 Task 4)
- **Covered by phase task:** Phase 4 Task 3: Session handle and extractor trait impls; Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

### AC5.2 Success: Two `SessionLayer<A>` and `SessionLayer<B>` with distinct `A ≠ B` and distinct cookie names coexist; each cookie is independent.
- **Test type:** integration (axum-level)
- **Test file(s):**
  - `tests/axum_integration.rs` (Phase 4 Task 4)
- **Test name(s):**
  - `axum_two_layers_with_distinct_types_coexist_seshcookie_rs_ac5_2`
- **Covered by phase task:** Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

### AC5.3 Success: A handler declaring `session: Option<Session<T>>` receives `None` when no matching layer is mounted.
- **Test type:** unit (extractor-level) + integration (axum-level)
- **Test file(s):**
  - `src/extract.rs` under `#[cfg(test)] mod tests` — `OptionalFromRequestParts` returning `Ok(None)` for empty `Parts` (Phase 4 Task 3)
  - `tests/axum_integration.rs` (Phase 4 Task 4)
- **Test name(s):**
  - Inline extractor `None`-on-missing test (Phase 4 Task 3)
  - `axum_handler_with_option_extractor_gets_none_when_layer_missing_seshcookie_rs_ac5_3` (Phase 4 Task 4)
  - `axum_handler_with_option_extractor_gets_some_when_layer_present_seshcookie_rs_ac5_3` (Phase 4 Task 4)
- **Covered by phase task:** Phase 4 Task 3: Session handle and extractor trait impls; Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

### AC5.4 Failure: A handler declaring `session: Session<T>` without a mounted `SessionLayer<T>` returns `SessionRejection::NotMounted` mapping to HTTP 500.
- **Test type:** unit (error-level) + integration (axum-level)
- **Test file(s):**
  - `src/error.rs` under `#[cfg(test)] mod tests` — `SessionRejection::NotMounted.into_response()` produces `StatusCode::INTERNAL_SERVER_ERROR` (Phase 4 Task 2)
  - `tests/axum_integration.rs` (Phase 4 Task 4)
- **Test name(s):**
  - Inline rejection-to-500 test (Phase 4 Task 2)
  - `axum_handler_without_layer_returns_http_500_seshcookie_rs_ac5_4` (Phase 4 Task 4)
- **Covered by phase task:** Phase 4 Task 2: SessionRejection with IntoResponse (HTTP 500); Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

### AC5.5 Edge: Extracting `Session<T>` twice in one handler returns handles sharing underlying state (Arc-clone semantics); mutation through one is visible in the other within the same request.
- **Test type:** unit (extractor-level) + integration (axum-level)
- **Test file(s):**
  - `src/extract.rs` under `#[cfg(test)] mod tests` — extract twice from the same `Parts`, mutate one, read the other (Phase 4 Task 3)
  - `tests/axum_integration.rs` — two-handle handler (Phase 4 Task 4)
- **Test name(s):**
  - Inline two-extraction shared-state test (Phase 4 Task 3)
  - `axum_two_handles_share_underlying_state_seshcookie_rs_ac5_5` (Phase 4 Task 4)
- **Covered by phase task:** Phase 4 Task 3: Session handle and extractor trait impls; Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

## AC6: Silent fallback on malformed cookies

### AC6.1 Success: A `Cookie` header containing a non-base64 value → handler sees `None`; request proceeds.
- **Test type:** unit (codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/codec.rs` under `#[cfg(test)] mod tests` — `decode_cookie(&[k], "@@@not-valid-base64@@@") -> None` (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - Inline codec non-base64 test (Phase 1 Task 5)
  - `http_level_non_base64_cookie_handler_sees_none_and_delete_emitted_seshcookie_rs_ac6_1` (Phase 3 Task 4)
- **Covered by phase task:** Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC6.2 Success: A cookie value shorter than 28 bytes → `None`.
- **Test type:** unit (AEAD-level)
- **Test file(s):**
  - `src/aead.rs` under `#[cfg(test)] mod tests` — `try_decrypt` with zero-length, 27-byte, and 28-byte (non-authenticating) inputs all return `None` (Phase 1 Task 3)
- **Test name(s):**
  - Inline AEAD minimum-length test; name or doc comment references `seshcookie_rs_ac6_2`
- **Covered by phase task:** Phase 1 Task 3: AEAD primitives (HKDF derivation, seal, rotation-aware try_decrypt)
- **Automation confidence:** High

### AC6.3 Success: A base64-decoding cookie that fails AEAD authentication → `None`.
- **Test type:** unit (codec-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/codec.rs` under `#[cfg(test)] mod tests` — seal with one key, attempt decrypt with disjoint keys (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - Inline codec AEAD-auth-fails test (Phase 1 Task 5)
  - `http_level_aead_authentication_failure_handler_sees_none_and_delete_emitted_seshcookie_rs_ac6_3` (Phase 3 Task 4)
- **Covered by phase task:** Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC6.4 Success: A cookie that decrypts but has `format_version ≠ 1` → `None`.
- **Test type:** unit (envelope-level)
- **Test file(s):**
  - `src/envelope.rs` under `#[cfg(test)] mod tests` — `decode_envelope(&[2, 0, ..])` returns `Err(EnvelopeError::BadVersion(2))`, also tests versions 0, 3, 255 (Phase 1 Task 4)
- **Test name(s):**
  - Inline envelope bad-version test; name or doc comment references `seshcookie_rs_ac6_4`
- **Covered by phase task:** Phase 1 Task 4: Envelope codec (layer-1 plaintext format)
- **Automation confidence:** High

### AC6.5 Success: A cookie that decrypts with valid version but contains invalid JSON for `T` → `None`.
- **Test type:** unit (codec-level, bytes-level) + integration (HTTP-level)
- **Test file(s):**
  - `src/codec.rs` under `#[cfg(test)] mod tests` — JSON-schema-mismatch test showing `decode_cookie` succeeds but `serde_json::from_slice::<TestPayload>` returns `Err` (Phase 1 Task 5)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - Inline codec bad-JSON-schema test (Phase 1 Task 5)
  - `http_level_bad_json_schema_handler_sees_none_and_delete_emitted_seshcookie_rs_ac6_5` (Phase 3 Task 4)
- **Covered by phase task:** Phase 1 Task 5: Cookie codec (glue envelope + AEAD + base64url) with proptest; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC6.6 Edge: A `Cookie` header with multiple cookies (`a=1; session=...; b=2`) correctly extracts the configured one.
- **Test type:** unit (service-helper) + integration (HTTP-level)
- **Test file(s):**
  - `src/layer.rs` under `#[cfg(test)] mod tests` — `extract_session_cookie_value` with multi-cookie header (Phase 3 Task 3)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - Inline multi-cookie-in-one-header helper test (Phase 3 Task 3)
  - `http_level_multiple_cookies_in_single_header_extracts_configured_seshcookie_rs_ac6_6` (Phase 3 Task 4)
- **Covered by phase task:** Phase 3 Task 3: SessionLayer, SessionService, request/response path; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC6.7 Edge: A request with two `Cookie` headers (RFC 6265 permits) is handled; both are scanned.
- **Test type:** unit (service-helper) + integration (HTTP-level)
- **Test file(s):**
  - `src/layer.rs` under `#[cfg(test)] mod tests` — `extract_session_cookie_value` with two `Cookie` headers (Phase 3 Task 3)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - Inline two-cookie-headers helper test (Phase 3 Task 3)
  - `http_level_multiple_cookie_headers_scanned_seshcookie_rs_ac6_7` (Phase 3 Task 4)
- **Covered by phase task:** Phase 3 Task 3: SessionLayer, SessionService, request/response path; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

## AC7: Configuration and defaults

### AC7.1 Success: `SessionConfig::default()` produces: `cookie_name = "session"`, `path = "/"`, `domain = None`, `max_age = 24h`, `secure = true`, `http_only = true`, `same_site = SameSite::Lax`, `refresh_after = None`.
- **Test type:** unit (config-level)
- **Test file(s):**
  - `src/config.rs` under `#[cfg(test)] mod tests` (Phase 3 Task 2)
- **Test name(s):**
  - Inline `SessionConfig::default()` per-field assertion test; name or doc comment references `seshcookie_rs_ac7_1`
- **Covered by phase task:** Phase 3 Task 2: SessionConfig with Default and consuming-builder setters
- **Automation confidence:** High

### AC7.2 Success: Each setter accepts its value and the attribute is reflected in emitted `Set-Cookie` headers; setters return `Self`.
- **Test type:** unit (config-level; setters return `Self`) + integration (HTTP-level; attributes appear in emitted header)
- **Test file(s):**
  - `src/config.rs` under `#[cfg(test)] mod tests` — chained-builder test exercises every setter and asserts `_ref` getters (Phase 3 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` — parse emitted `Set-Cookie` and assert every configured attribute (Phase 3 Task 4)
- **Test name(s):**
  - Inline chained-builder test; name or doc comment references `seshcookie_rs_ac7_2` (Phase 3 Task 2)
  - `http_level_set_cookie_reflects_all_config_attributes_seshcookie_rs_ac7_2` (Phase 3 Task 4)
- **Covered by phase task:** Phase 3 Task 2: SessionConfig with Default and consuming-builder setters; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC7.3 Failure: `SessionLayer::new(SessionKeys::new(&[]), _)` → `BuildError::EmptyKey`.
- **Test type:** unit (keys-level) + doc
- **Test file(s):**
  - `src/keys.rs` under `#[cfg(test)] mod tests` — `SessionKeys::new(&[])` returns `Err(BuildError::EmptyKey)` (Phase 1 Task 2)
  - `src/error.rs` doc example on `BuildError` also asserts `SessionKeys::new(&[]).unwrap_err() == BuildError::EmptyKey` (Phase 5 Task 3)
- **Test name(s):**
  - Inline empty-key validation test; name or doc comment references `seshcookie_rs_ac7_3` (Phase 1 Task 2)
  - `BuildError` doc-test (Phase 5 Task 3)
- **Covered by phase task:** Phase 1 Task 2: Build error and session key validation; Phase 5 Task 3: Per-module doc comments and per-public-item doc examples
- **Automation confidence:** High

### AC7.4 Failure: `SessionLayer::new(SessionKeys::new(&[0u8; 15]), _)` → `BuildError::ShortKey { len: 15 }`.
- **Test type:** unit (keys-level)
- **Test file(s):**
  - `src/keys.rs` under `#[cfg(test)] mod tests` — `SessionKeys::new(&[0u8; 15])` returns `Err(BuildError::ShortKey { len: 15 })`; covers `with_fallback` and `with_fallbacks` too (Phase 1 Task 2)
- **Test name(s):**
  - Inline short-key validation test; name or doc comment references `seshcookie_rs_ac7_4`
- **Covered by phase task:** Phase 1 Task 2: Build error and session key validation
- **Automation confidence:** High

### AC7.5 Edge: `SessionLayer::new` with a 16-byte secret succeeds (minimum length).
- **Test type:** unit (keys-level)
- **Test file(s):**
  - `src/keys.rs` under `#[cfg(test)] mod tests` — `SessionKeys::new(&[0u8; 16])` returns `Ok(_)` with `total_keys() == 1` (Phase 1 Task 2)
- **Test name(s):**
  - Inline 16-byte minimum-length test; name or doc comment references `seshcookie_rs_ac7_5`
- **Covered by phase task:** Phase 1 Task 2: Build error and session key validation
- **Automation confidence:** High

### AC7.6 Edge: Emitted `Set-Cookie` on normal set omits `Max-Age` and `Expires` (browser session-cookie semantics).
- **Test type:** unit (cookie-builder) + integration (HTTP-level)
- **Test file(s):**
  - `src/layer.rs` under `#[cfg(test)] mod tests` — `build_set_cookie` output contains no `Max-Age=` or `Expires=` substrings (Phase 3 Task 3)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` — parse emitted `Set-Cookie` and assert `c.max_age() == None && c.expires() == None` (Phase 3 Task 4)
- **Test name(s):**
  - Inline `build_set_cookie` attribute-absence test (Phase 3 Task 3)
  - `http_level_normal_set_has_no_max_age_no_expires_seshcookie_rs_ac7_6` (Phase 3 Task 4)
- **Covered by phase task:** Phase 3 Task 3: SessionLayer, SessionService, request/response path; Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

## AC8: Sliding refresh (opt-in)

### AC8.1 Success: With `refresh_after(None)` (default), a session 23h old under a 24h `max_age` reads with zero `Set-Cookie` emissions.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_refresh_none_no_emission_at_23h_seshcookie_rs_ac8_1` (Phase 2)
  - `http_level_refresh_none_no_emission_at_23h_seshcookie_rs_ac8_1` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC8.2 Success: With `refresh_after(Some(1h))`, a session issued 30 min ago reads without a `Set-Cookie` emission (within refresh window).
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_refresh_within_window_no_emission_seshcookie_rs_ac8_2` (Phase 2)
  - `http_level_refresh_1h_within_window_no_emission_seshcookie_rs_ac8_2` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC8.3 Success: With `refresh_after(Some(1h))` and `max_age(24h)`, a session issued 2h ago reads; response emits exactly one `Set-Cookie` with same payload but `issued_at = now`.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_refresh_threshold_exceeded_emits_bumped_issued_at_seshcookie_rs_ac8_3` (Phase 2)
  - `http_level_refresh_1h_exceeded_emits_bumped_issued_at_seshcookie_rs_ac8_3` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC8.4 Edge: Simultaneous refresh-triggered rewrite + rotation migration → one `Set-Cookie` reflecting both: bumped `issued_at` and primary-key encryption.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_refresh_plus_rotation_emits_bumped_issued_at_seshcookie_rs_ac8_4` (Phase 2)
  - `http_level_refresh_plus_rotation_one_emission_seshcookie_rs_ac8_4` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

### AC8.5 Edge: With `refresh_after(Some(1h))`, a session 25h old under `max_age(24h)` is rejected as expired — not refreshed.
- **Test type:** unit (state-machine) + integration (HTTP-level)
- **Test file(s):**
  - `src/state.rs` under `#[cfg(test)] mod tests` (Phase 2 Task 2)
  - `src/layer.rs` under `#[cfg(test)] mod integration_tests` (Phase 3 Task 4)
- **Test name(s):**
  - `should_rewrite_25h_old_with_refresh_returns_delete_seshcookie_rs_ac8_5` (Phase 2)
  - `http_level_25h_old_rejected_not_refreshed_seshcookie_rs_ac8_5` (Phase 3)
- **Covered by phase task:** Phase 2 Task 2: should_rewrite decision function (full rewrite decision table); Phase 3 Task 4: Tower-level integration tests (full decision table + HTTP semantics)
- **Automation confidence:** High

## AC9: Concurrency and async discipline

### AC9.1 Success: All `Session<T>` handle methods (`get`, `insert`, `take`, `clear`, `modify`) are `async` — verified at compile time by doc-tests that `.await` them.
- **Test type:** doc (compile-time proof via `.await`) + unit (behavioral)
- **Test file(s):**
  - `src/extract.rs` — doc examples on `Session::get`, `Session::insert`, `Session::take`, `Session::clear`, `Session::modify` each `.await` the method (Phase 4 Task 3)
  - `src/extract.rs` under `#[cfg(test)] mod tests` — five named tests `session_get_is_async`, `session_insert_is_async`, `session_take_is_async`, `session_clear_is_async`, `session_modify_is_async` (Phase 4 Task 3)
- **Test name(s):**
  - `session_get_is_async`, `session_insert_is_async`, `session_take_is_async`, `session_clear_is_async`, `session_modify_is_async` — each references `seshcookie_rs_ac9_1` in a doc comment or name suffix
  - Five doc-test `.await`-proof examples embedded in each method's doc comment
- **Covered by phase task:** Phase 4 Task 3: Session handle and extractor trait impls
- **Automation confidence:** High

### AC9.2 Success: 100 concurrent requests via `tokio::join!` on a multi-threaded runtime, each with its own cookie, complete correctly without cross-request state bleed or deadlock.
- **Test type:** integration (axum-level, multi-thread runtime)
- **Test file(s):**
  - `tests/axum_integration.rs` (Phase 4 Task 4)
- **Test name(s):**
  - `axum_100_concurrent_requests_multi_thread_runtime_seshcookie_rs_ac9_2_ac9_3`
- **Covered by phase task:** Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

### AC9.3 Edge: The full test suite passes under `#[tokio::test(flavor = "multi_thread", worker_threads = 4)]`.
- **Test type:** integration (axum-level, annotation audit)
- **Test file(s):**
  - `tests/axum_integration.rs` (Phase 4 Task 4)
- **Test name(s):**
  - `axum_all_integration_tests_run_on_multi_thread_runtime_seshcookie_rs_ac9_3` — self-auditing test that greps the file for bare `#[tokio::test]` and asserts zero matches; and `axum_100_concurrent_requests_multi_thread_runtime_seshcookie_rs_ac9_2_ac9_3` doubles as the positive-case verification
- **Covered by phase task:** Phase 4 Task 4: axum integration tests and login example
- **Automation confidence:** High

## AC10: Crates.io publication readiness

These are CI/tooling gates rather than Rust-level tests. Each is verified by a specific `cargo ...` invocation executed as a CI job in `.github/workflows/ci.yml` and/or as a local pre-publish verification step (Phase 5 Task 5).

### AC10.1 Success: `cargo publish --dry-run` exits 0.
- **Test type:** integration (CI command gate)
- **Test file(s):**
  - No test file. CI verification via `cargo publish --dry-run` (final pre-publish step; Phase 5 Task 5).
- **Verification command:** `cargo publish --dry-run` (append `--allow-dirty` only when the working tree has uncommitted changes; CI environments run with a clean tree and omit the flag)
- **Covered by phase task:** Phase 5 Task 1: Finalize Cargo.toml metadata and add docs.rs config; Phase 5 Task 5: Pre-publish verification (`cargo publish --dry-run`)
- **Automation confidence:** High

### AC10.2 Success: `cargo doc --no-deps` produces documentation for every public item with zero warnings.
- **Test type:** integration (CI command gate)
- **Test file(s):**
  - No test file. CI verification via `cargo doc`. Content is authored in `src/lib.rs`, `README.md`, per-module `//!` blocks, and per-public-item doc comments (Phase 5 Tasks 2 and 3).
- **Verification command:** `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` (also a targeted `cargo rustdoc --all-features -- -D rustdoc::missing_crate_level_docs -D rustdoc::broken_intra_doc_links` sanity sweep)
- **Covered by phase task:** Phase 5 Task 2: Expand README.md; Phase 5 Task 3: Per-module doc comments and per-public-item doc examples; Phase 5 Task 5: Pre-publish verification (`cargo publish --dry-run`)
- **Automation confidence:** High

### AC10.3 Success: `cargo test --all-features` passes on stable and MSRV 1.95.
- **Test type:** integration (CI command gate)
- **Test file(s):**
  - No dedicated test file. CI matrix runs the full test suite on both toolchains via `.github/workflows/ci.yml`'s `test` job (Phase 5 Task 4).
- **Verification command:** `cargo test --all-features` (CI matrix: `toolchain: [stable, "1.95"]`)
- **Covered by phase task:** Phase 5 Task 4: CI workflow and cargo-deny config; Phase 5 Task 5: Pre-publish verification (`cargo publish --dry-run`)
- **Automation confidence:** High

### AC10.4 Success: `cargo clippy --all-targets --all-features -- -D warnings` passes.
- **Test type:** integration (CI command gate)
- **Test file(s):**
  - No test file. CI verification via the `clippy` matrix job on both stable and 1.95 (Phase 5 Task 4).
- **Verification command:** `cargo clippy --all-targets --all-features -- -D warnings`
- **Covered by phase task:** Phase 5 Task 4: CI workflow and cargo-deny config; Phase 5 Task 5: Pre-publish verification (`cargo publish --dry-run`)
- **Automation confidence:** High

### AC10.5 Success: `cargo test --doc` compiles and runs every public-API doc example.
- **Test type:** doc (CI command gate)
- **Test file(s):**
  - Doc examples embedded in `README.md` (included via `#![doc = include_str!("../README.md")]`) and in every public-item doc comment across `src/error.rs`, `src/keys.rs`, `src/config.rs`, `src/layer.rs`, `src/extract.rs` (Phase 5 Tasks 2 and 3).
- **Verification command:** `cargo test --doc --all-features`
- **Covered by phase task:** Phase 5 Task 2: Expand README.md; Phase 5 Task 3: Per-module doc comments and per-public-item doc examples; Phase 5 Task 4: CI workflow and cargo-deny config; Phase 5 Task 5: Pre-publish verification (`cargo publish --dry-run`)
- **Automation confidence:** High

### AC10.6 Success: `cargo llvm-cov --fail-under-lines 95` passes.
- **Test type:** integration (CI command gate)
- **Test file(s):**
  - No test file. The coverage is computed over the entire test suite; the `coverage` CI job enforces the 95% line threshold (Phase 5 Task 4).
- **Verification command:** `cargo llvm-cov --all-features --workspace --fail-under-lines 95`
- **Covered by phase task:** Phase 5 Task 4: CI workflow and cargo-deny config; Phase 5 Task 5: Pre-publish verification (`cargo publish --dry-run`)
- **Automation confidence:** High

### AC10.7 Success: `cargo deny check` passes.
- **Test type:** integration (CI command gate)
- **Test file(s):**
  - `deny.toml` configures the license allowlist, advisory gates, bans, and source restrictions (Phase 5 Task 4).
- **Verification command:** `cargo deny check`
- **Covered by phase task:** Phase 5 Task 4: CI workflow and cargo-deny config; Phase 5 Task 5: Pre-publish verification (`cargo publish --dry-run`)
- **Automation confidence:** High

## Human Verification

No acceptance criterion in this plan requires human verification. Every AC is mapped to either a Rust-level automated test (unit, integration, or doc) or a CI command gate that runs unattended.

Rationale: the library has no UI, no real-browser behavior (all cookie attributes and header emission are verified by parsing the emitted `Set-Cookie` strings, not by observing browser state), and no wall-clock dependence (tests inject a clock via `SessionLayer::with_clock`). Every behavioral contract surfaces as a testable function return value, an HTTP response attribute, or a CI command exit code.

The only operator-gated post-verification step — the actual `cargo publish` (without `--dry-run`) — is explicitly outside AC10's scope per the design plan. AC10.1 only requires the dry-run, which is fully automatable. Creating the GitHub repository at `https://github.com/bpowers/seshcookie-rs` is likewise an operator setup task, flagged in Phase 5's prerequisites rather than an acceptance criterion.

## Summary statistics

- Total AC cases: 50
  - AC1: 4 (AC1.1-4)
  - AC2: 4 (AC2.1-4)
  - AC3: 6 (AC3.1-6)
  - AC4: 6 (AC4.1-6)
  - AC5: 5 (AC5.1-5)
  - AC6: 7 (AC6.1-7)
  - AC7: 6 (AC7.1-6)
  - AC8: 5 (AC8.1-5)
  - AC9: 3 (AC9.1-3)
  - AC10: 7 (AC10.1-7; CI command gates)
- Automated: 50
  - Unit-test-covered: 45
  - Integration-test-covered: 34
  - Doc-test-covered: 7 (AC9.1 five methods; AC7.3 as a secondary doc assertion; AC10.5 as the containing gate for every doc example in the crate)
  - CI-gate-covered (no Rust-level test): 7 (all of AC10.1-7)
- Human-only: 0
