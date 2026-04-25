# seshcookie-rs Human Test Plan

Per the project's `test-requirements.md`, no acceptance criterion (AC1.1 through AC10.7) requires human verification - every contract is exercised by a Rust-level automated test (unit, integration, or doc) or an unattended CI command gate. The plan below covers two narrow areas that sit *outside* the AC scope: an operator smoke test of the example app (sanity-check the full HTTP path against a real `curl` flow) and the operator-gated post-acceptance steps (publishing to crates.io, creating the GitHub repo) that the design plan deliberately keeps off the AC list.

## Prerequisites

- Local toolchain: stable Rust + Rust 1.95 installed via rustup (`rustup toolchain install 1.95.0`).
- All CI gates pass locally:
  - `cargo fmt --check`
  - `cargo clippy --all-targets --all-features -- -D warnings`
  - `cargo test --all-features` (stable and 1.95)
  - `cargo test --doc --all-features`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`
  - `cargo llvm-cov --all-features --workspace --fail-under-lines 95` (requires `cargo-llvm-cov`)
  - `cargo deny check` (requires `cargo-deny`)
- `curl` available on PATH for the example smoke test.
- A clean git working tree (so `cargo publish --dry-run` does not need `--allow-dirty`).

## Smoke Test: axum_login example

This exercises the full HTTP path - Tower middleware, AEAD seal/decrypt, `Session<T>` extractor, `Set-Cookie` emission, cookie-jar replay, and explicit `clear()` - against a real socket rather than `Router::oneshot`. The automated tests cover every individual mechanism, but a quick end-to-end smoke test reassures an operator that nothing breaks at the syscall boundary.

| Step | Action | Expected |
|------|--------|----------|
| 1 | Run `cargo run --example axum_login` from the repo root | Binary builds, prints `listening on http://127.0.0.1:3000`, and stays running |
| 2 | In a second terminal: `curl -i -c /tmp/jar -X POST http://127.0.0.1:3000/login -H 'content-type: application/json' -d '{"name":"alice"}'` | HTTP 204 No Content; response carries one `set-cookie: session=...; HttpOnly; SameSite=Lax; Path=/` header. The cookie value is opaque base64url-no-pad bytes (~120-200 chars). |
| 3 | Inspect `/tmp/jar`: `cat /tmp/jar` | The file contains a `session` cookie line with the same value as step 2's `set-cookie`. |
| 4 | `curl -i -b /tmp/jar http://127.0.0.1:3000/me` | HTTP 200 OK; body is JSON `{"id":1,"name":"alice"}`. Response carries **no** `set-cookie` header (read-only handler, AC3.1). |
| 5 | `curl -i -b /tmp/jar http://127.0.0.1:3000/me` (a second time) | HTTP 200 OK; body identical to step 4; still no `set-cookie` header. Confirms idempotent reads do not churn the cookie. |
| 6 | `curl -i -b /tmp/jar -X POST http://127.0.0.1:3000/logout` | HTTP 204 No Content; response carries one `set-cookie: session=; Max-Age=0; Expires=<date in past>; ...` header (AC3.5). |
| 7 | `curl -i -b /tmp/jar http://127.0.0.1:3000/me` | HTTP 401 Unauthorized - the prior cookie's session was cleared. |
| 8 | Without the jar: `curl -i http://127.0.0.1:3000/me` | HTTP 401 Unauthorized; no `set-cookie` header (no session was ever created on this request). |
| 9 | Tamper test: take the cookie value from step 2, flip a single character (e.g. swap the last char), curl with the tampered cookie: `curl -i -H 'cookie: session=<tampered>' http://127.0.0.1:3000/me` | HTTP 401 Unauthorized; response carries one `set-cookie: session=; Max-Age=0; ...` header (AC1.4 / AC6.3 - silent fallback emits a delete to clean up the bad cookie). |
| 10 | Stop the server with Ctrl-C | Server exits cleanly without panic output. |

## End-to-End Verification: Multi-Layer Composition

The automated tests cover this in `axum_two_layers_with_distinct_types_coexist_seshcookie_rs_ac5_2` and `http_level_two_session_layers_coexist_without_interference`. No additional manual scenario is needed - these tests already exercise two distinct payload types and two distinct cookie names on the same router.

## Operator-Gated Post-Verification Steps

These are explicitly outside the AC scope (per the test-requirements.md "Human Verification" section) but still need a human to drive them. The checklist:

| Step | Action | Expected |
|------|--------|----------|
| 1 | `cargo publish --dry-run` from repo root with a clean git working tree | Exits 0; output includes `Finished` and `Packaged N files, ... in seshcookie-0.1.0.crate`. (AC10.1 dry-run gate; this is the same command CI runs.) |
| 2 | Create the GitHub repo at `https://github.com/bpowers/seshcookie-rs` (operator setup task) | Repo exists with `main` branch pushed; CI badge resolvable from `README.md` once a workflow run completes. |
| 3 | Push to GitHub: `git remote add origin git@github.com:bpowers/seshcookie-rs.git && git push -u origin main` (only if not already pushed) | Push succeeds; GitHub Actions starts running the CI workflow. |
| 4 | Wait for the GitHub Actions CI run to complete on the pushed `main` (all jobs: `fmt`, `clippy [stable, 1.95]`, `test [stable, 1.95]`, `coverage`, `deny`, `msrv`) | All jobs green. Coverage job reports >= 95% line coverage. |
| 5 | Final pre-publish: `cargo publish` (no `--dry-run`) | Exits 0; the `seshcookie` v0.1.0 crate is uploaded to crates.io. (Operator-gated by design - the AC stops at the dry-run.) |
| 6 | Visit https://crates.io/crates/seshcookie and https://docs.rs/seshcookie/0.1.0 (the latter takes a few minutes after publish) | Crate page renders metadata correctly. docs.rs successfully renders all public items with the `docsrs`-gated `doc_auto_cfg` annotations. |
| 7 | Tag and push the release: `git tag v0.1.0 && git push origin v0.1.0` | Tag visible on GitHub; future releases use the same convention. |

## Traceability

| AC | Automated coverage | Manual step (if any) |
|----|-------------------|----------------------|
| AC1.1-AC1.4 | codec, AEAD, layer, axum_integration | smoke step 2, 4 (round-trip), step 9 (tamper) |
| AC2.1-AC2.4 | envelope, state, layer | none required |
| AC3.1-AC3.6 | state, layer | smoke steps 4-5 (read-only no-churn), 6 (clear emits delete), 7-8 (clear no-cookie) |
| AC4.1-AC4.6 | aead, codec, state, layer | none required |
| AC5.1-AC5.5 | extract, error, axum_integration | smoke step 2 (extractor works), step 8 (`Option<Session<T>>` returns Some when layer mounted) |
| AC6.1-AC6.7 | codec, aead, envelope, layer | smoke step 9 (silent fallback on tamper) |
| AC7.1-AC7.6 | config, layer | smoke step 2 attribute inspection (HttpOnly, SameSite, Path) |
| AC8.1-AC8.5 | state, layer | none required |
| AC9.1-AC9.3 | extract (incl. doc-tests), tests/axum_integration | none required |
| AC10.1 | CI command gate | post-verification step 1 (operator-driven dry-run) |
| AC10.2-AC10.7 | CI command gates | post-verification step 4 (operator confirms CI green on pushed `main`) |
| (out-of-scope) | n/a | post-verification steps 2, 3, 5, 6, 7 (repo creation, real publish, tagging) |
