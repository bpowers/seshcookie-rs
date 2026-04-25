//! Tower [`Layer`] and [`Service`] wiring. This module is framework-agnostic;
//! Axum-specific extractor ergonomics layer on top in `src/extract.rs` (Phase 4).
//!
//! pattern: Imperative Shell
//!
//! This is the I/O-touching layer that wraps the functional core in
//! `src/{aead,codec,envelope,state}.rs`. It owns the OS RNG handle, reads the
//! wall clock, parses HTTP headers, and emits `Set-Cookie` on the response.
//! All decisions about *whether* to rewrite are delegated to the pure
//! [`state::should_rewrite`] decision function; this module is responsible for
//! the side-effecting steps that surround it.
//!
//! # Model
//!
//! - [`SessionLayer<T>`] is constructed once per application startup from a
//!   [`SessionKeys`] and a [`SessionConfig`]. It eagerly derives the
//!   [`DerivedKey`] list (HKDF per key) and primes the OS RNG so the request
//!   path never blocks on `SystemRandom` initialization.
//! - [`SessionService<S, T>`] wraps an inner Tower service. Its `Service::call`
//!   decrypts the incoming cookie (if any), deserializes the JSON payload as
//!   `T`, inserts a `Arc<tokio::sync::Mutex<SessionState<T>>>` into the request
//!   extensions, delegates to the inner service, and then consults
//!   [`state::should_rewrite`] on the response path, appending exactly one
//!   `Set-Cookie` header if warranted.

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::SystemTime;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use http::{HeaderValue, Request, Response};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::Mutex;
use tower::{Layer, Service};

use crate::aead::{self, DerivedKey};
use crate::codec;
use crate::config::SessionConfig;
use crate::envelope;
use crate::error::BuildError;
use crate::keys::SessionKeys;
use crate::state::{self, DecodedCookie, RewriteAction, SessionState};

/// A Tower [`Layer`] producing a [`SessionService`] wrapping an inner service.
///
/// Each `SessionLayer<T>` is parameterized by a typed session payload `T`.
/// Multiple layers with distinct `T`s and distinct cookie names may be
/// composed on the same service stack.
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

impl<T> SessionLayer<T> {
    /// Build a new layer from a validated key list and a config.
    ///
    /// Returns [`BuildError`] if any additional policy-level validation fails.
    /// Today this function is infallible beyond the per-key validation that
    /// already happened inside [`SessionKeys::new`]; the `Result` is retained
    /// for forward compatibility.
    ///
    /// At construction time this function:
    ///
    /// 1. Derives each IKM in `keys` via HKDF-SHA256 and stores the resulting
    ///    [`DerivedKey`] list in `Arc<[_]>`.
    /// 2. Constructs a single [`SystemRandom`] and primes it with a one-byte
    ///    `fill` so the first request-path seal does not pay the cost of OS
    ///    RNG initialization.
    ///
    /// # Examples
    ///
    /// ```
    /// use seshcookie::{SessionConfig, SessionKeys, SessionLayer};
    ///
    /// #[derive(serde::Serialize, serde::Deserialize)]
    /// struct AppSession { user_id: u64 }
    ///
    /// let keys = SessionKeys::new(&[0u8; 32]).expect("32-byte secret is valid");
    /// let layer: SessionLayer<AppSession> =
    ///     SessionLayer::new(keys, SessionConfig::default()).expect("build");
    /// let _layer_clone = layer.clone();
    /// ```
    pub fn new(keys: SessionKeys, config: SessionConfig) -> Result<Self, BuildError> {
        let derived: Vec<DerivedKey> = keys.ikm_in_order().map(DerivedKey::derive).collect();
        let derived: Arc<[DerivedKey]> = derived.into();

        let rng = SystemRandom::new();
        // Force OS RNG initialization at startup. Otherwise the first call to
        // `fill` on the request path can block while the kernel collects
        // entropy.
        let mut prime = [0u8; 1];
        rng.fill(&mut prime)
            .expect("OS RNG initialization is required for any subsequent seal; failure is fatal");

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
///
/// Users typically interact with [`SessionLayer`]; `SessionService` is exposed
/// so downstream code can name the middleware type (for example, when boxing
/// services for fallback routing).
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

/// Extract the configured cookie value from all `Cookie` headers on a request.
///
/// Handles two RFC 6265 edge cases simultaneously:
///
/// - Multiple cookies in a single header (`a=1; session=xyz; b=2`) — the
///   semicolon-separated list is parsed and each name/value pair inspected.
/// - Multiple `Cookie` headers on the same request — `HeaderMap::get_all`
///   yields every entry; each is scanned in order.
///
/// Returns the first match across all headers. Malformed individual cookies
/// are silently skipped: a single bad sibling cookie never prevents a
/// well-formed session cookie from being found.
fn extract_session_cookie_value(headers: &http::HeaderMap, cookie_name: &str) -> Option<String> {
    for hval in headers.get_all(http::header::COOKIE) {
        let Ok(s) = hval.to_str() else { continue };
        for parsed in cookie::Cookie::split_parse(s.to_string()) {
            let Ok(c) = parsed else { continue };
            if c.name() == cookie_name {
                return Some(c.value().to_string());
            }
        }
    }
    None
}

/// Build the `Set-Cookie` for a normal session set.
///
/// Omits `Max-Age` and `Expires` so the result is a browser session cookie
/// (seshcookie-rs.AC7.6). `Secure`, `HttpOnly`, `SameSite`, `Path`, and the
/// optional `Domain` reflect the supplied config.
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

/// Build the cookie-delete `Set-Cookie`: empty value, `Max-Age=0`, `Expires`
/// in the past, with the same `Path` / `Domain` as a regular set
/// (seshcookie-rs.AC3.5).
fn build_delete_cookie(config: &SessionConfig) -> cookie::Cookie<'_> {
    let mut builder = cookie::Cookie::build((config.cookie_name.clone(), String::new()))
        .path(config.path.clone())
        .secure(config.secure)
        .http_only(config.http_only)
        .same_site(config.same_site)
        .removal();
    if let Some(d) = &config.domain {
        builder = builder.domain(d.clone());
    }
    builder.build()
}

impl<S, T, ReqBody, ResBody> Service<Request<ReqBody>> for SessionService<S, T>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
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
        // `self.inner` was just polled-ready by the caller; we must drive that
        // exact instance through `call`, not the freshly cloned one.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let layer = Arc::clone(&self.layer);

        Box::pin(async move {
            let now = SystemTime::now();
            let (mut parts, body) = req.into_parts();

            // --- request path -------------------------------------------------
            let cookie_value =
                extract_session_cookie_value(&parts.headers, &layer.config.cookie_name);

            let decoded: Option<DecodedCookie<T>> = cookie_value.as_deref().and_then(|v| {
                let (issued_at, payload_json, key_idx) = codec::decode_cookie(&layer.keys, v)?;
                let payload: T = serde_json::from_slice(&payload_json).ok()?;
                // Reconstruct the layer-1 plaintext from the decoded `issued_at`
                // and serialized payload bytes, then SHA-256 it for the
                // response-path no-op-rewrite suppression compare.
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

            // For malformed-but-present cookies (unknown key, base64 bad,
            // schema-mismatched JSON, ...) `from_decrypt` returns the
            // empty-state shape because its input was `None`. That shape
            // would suppress the response-path delete since
            // `original_plaintext_hash` is `None`. Override here: a marker
            // hash plus `needs_rewrite = true` together force the Delete
            // branch of `should_rewrite`. The marker bytes never reach the
            // wire — only `RewriteAction::Delete` is observable downstream.
            let state = if malformed_cookie_present {
                SessionState {
                    payload: None,
                    issued_at: now,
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

            // --- handler ------------------------------------------------------
            let mut response = inner.call(req).await?;

            // --- response path ------------------------------------------------
            let action = {
                let guard = state_arc.lock().await;
                state::should_rewrite(
                    &guard,
                    layer.config.max_age,
                    layer.config.refresh_after,
                    now,
                )
            };

            match action {
                RewriteAction::None => {}
                RewriteAction::Emit {
                    plaintext,
                    issued_at,
                } => {
                    // The decision function already chose `effective_issued_at`
                    // and built the layer-1 plaintext. Sealing under the
                    // primary key guarantees AC4.2's "auto-migrate to primary"
                    // even when the cookie originally arrived under a fallback.
                    let sealed = aead::seal(&layer.keys[0], &*layer.rng, &plaintext);
                    let b64 = BASE64_URL_SAFE_NO_PAD.encode(&sealed);
                    let cookie = build_set_cookie(&layer.config, b64);
                    let hval = HeaderValue::try_from(cookie.to_string())
                        .expect("cookie::Cookie::to_string produces valid header bytes");
                    response
                        .headers_mut()
                        .append(http::header::SET_COOKIE, hval);
                    // `issued_at` is already authenticated inside `plaintext`;
                    // we keep it bound here so a tracing build can log it
                    // without re-decoding the envelope.
                    #[cfg(feature = "tracing")]
                    tracing::trace!(
                        cookie_name = %layer.config.cookie_name,
                        ?issued_at,
                        "seshcookie: emitted Set-Cookie"
                    );
                    #[cfg(not(feature = "tracing"))]
                    let _ = issued_at;
                }
                RewriteAction::Delete => {
                    let cookie = build_delete_cookie(&layer.config);
                    let hval = HeaderValue::try_from(cookie.to_string())
                        .expect("cookie::Cookie::to_string produces valid header bytes");
                    response
                        .headers_mut()
                        .append(http::header::SET_COOKIE, hval);
                    #[cfg(feature = "tracing")]
                    tracing::trace!(
                        cookie_name = %layer.config.cookie_name,
                        "seshcookie: emitted Set-Cookie delete"
                    );
                }
            }

            Ok(response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use http::HeaderMap;

    /// Build a `HeaderMap` with the given `Cookie` header values, in order.
    fn headers_with_cookies(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for v in values {
            headers.append(
                http::header::COOKIE,
                HeaderValue::from_str(v).expect("test cookie value must be valid header bytes"),
            );
        }
        headers
    }

    // --- extract_session_cookie_value -----------------------------------------

    /// seshcookie-rs.AC6.6: a single `Cookie` header carrying multiple cookies
    /// (`a=1; session=FIRST; b=2`) yields the configured one. The middleware
    /// never confuses sibling cookies for the session cookie.
    #[test]
    fn extract_finds_session_in_multi_cookie_header_seshcookie_rs_ac6_6() {
        let headers = headers_with_cookies(&["a=1; session=FIRST; b=2"]);
        let got = extract_session_cookie_value(&headers, "session");
        assert_eq!(got.as_deref(), Some("FIRST"));
    }

    /// seshcookie-rs.AC6.7: RFC 6265 permits multiple `Cookie` headers on a
    /// single request. `extract_session_cookie_value` scans every header,
    /// returning the first match found (here, the cookie in the second
    /// header).
    #[test]
    fn extract_scans_multiple_cookie_headers_seshcookie_rs_ac6_7() {
        let headers = headers_with_cookies(&["a=1", "session=SECOND; b=2"]);
        let got = extract_session_cookie_value(&headers, "session");
        assert_eq!(got.as_deref(), Some("SECOND"));
    }

    /// When the configured cookie name is not present, the helper returns
    /// `None`. Sibling cookies that exist but do not match the configured
    /// name must not leak through as a false positive.
    #[test]
    fn extract_returns_none_when_session_cookie_absent() {
        let headers = headers_with_cookies(&["a=1; b=2"]);
        let got = extract_session_cookie_value(&headers, "session");
        assert!(got.is_none(), "no session cookie present, got {got:?}");
    }

    /// A request with no `Cookie` header at all yields `None`.
    #[test]
    fn extract_returns_none_when_no_cookie_header() {
        let headers = HeaderMap::new();
        let got = extract_session_cookie_value(&headers, "session");
        assert!(got.is_none());
    }

    /// Multiple session-named cookies spread across two `Cookie` headers:
    /// the first match in header-iteration order wins. This test pins the
    /// "first match" behavior so future refactors that change iteration order
    /// surface the regression.
    #[test]
    fn extract_returns_first_match_across_headers() {
        let headers = headers_with_cookies(&["session=ONE", "session=TWO"]);
        let got = extract_session_cookie_value(&headers, "session");
        assert_eq!(got.as_deref(), Some("ONE"));
    }

    /// A header containing a non-ASCII byte fails `HeaderValue::to_str`; the
    /// helper skips that header and continues with the rest. Subsequent
    /// headers must still be scanned.
    #[test]
    fn extract_skips_non_ascii_header_and_continues() {
        let mut headers = HeaderMap::new();
        // 0xFF is outside ASCII; HeaderValue accepts it but `to_str` fails.
        headers.append(
            http::header::COOKIE,
            HeaderValue::from_bytes(b"\xff").expect("HeaderValue accepts opaque bytes"),
        );
        headers.append(
            http::header::COOKIE,
            HeaderValue::from_static("session=GOOD"),
        );
        let got = extract_session_cookie_value(&headers, "session");
        assert_eq!(got.as_deref(), Some("GOOD"));
    }

    // --- build_set_cookie -----------------------------------------------------

    /// seshcookie-rs.AC7.6: a normal `Set-Cookie` for a session set has no
    /// `Max-Age` and no `Expires` attribute, making it a browser session
    /// cookie (cleared when the browser closes). The other configured
    /// attributes (`Path`, `HttpOnly`, `Secure`, `SameSite`) are reflected
    /// in the rendered header value.
    #[test]
    fn build_set_cookie_omits_max_age_and_expires_seshcookie_rs_ac7_6() {
        let config = SessionConfig::default();
        let cookie = build_set_cookie(&config, "VAL".to_string());
        let rendered = cookie.to_string();

        assert!(
            !rendered.contains("Max-Age"),
            "normal set must not include Max-Age; got: {rendered}"
        );
        assert!(
            !rendered.contains("Expires"),
            "normal set must not include Expires; got: {rendered}"
        );
        assert!(
            rendered.contains("Path=/"),
            "configured Path must be reflected; got: {rendered}"
        );
        assert!(
            rendered.contains("HttpOnly"),
            "configured HttpOnly must be reflected; got: {rendered}"
        );
        assert!(
            rendered.contains("Secure"),
            "configured Secure must be reflected; got: {rendered}"
        );
        assert!(
            rendered.contains("SameSite=Lax"),
            "configured SameSite must be reflected; got: {rendered}"
        );
        assert!(
            rendered.starts_with("session=VAL"),
            "name=value prefix must come first; got: {rendered}"
        );
    }

    /// Custom config values are reflected in the rendered cookie. This is the
    /// per-attribute portion of seshcookie-rs.AC7.2; full end-to-end coverage
    /// (through the Tower service) lives in Phase 4.
    #[test]
    fn build_set_cookie_reflects_custom_config_seshcookie_rs_ac7_2() {
        use crate::config::SameSite;
        use std::time::Duration;

        let config = SessionConfig::default()
            .cookie_name("CUSTOM")
            .path("/api")
            .domain("x.test")
            .secure(false)
            .http_only(false)
            .same_site(SameSite::Strict)
            .max_age(Duration::from_secs(60));
        let cookie = build_set_cookie(&config, "VAL".to_string());
        let rendered = cookie.to_string();

        assert!(rendered.starts_with("CUSTOM=VAL"));
        assert!(rendered.contains("Path=/api"));
        assert!(rendered.contains("Domain=x.test"));
        assert!(rendered.contains("SameSite=Strict"));
        assert!(
            !rendered.contains("HttpOnly"),
            "http_only=false must omit HttpOnly: {rendered}"
        );
        assert!(
            !rendered.contains("Secure"),
            "secure=false must omit Secure: {rendered}"
        );
        // max_age on the config is the *server-side* expiry; it is intentionally
        // NOT reflected on the wire (AC7.6).
        assert!(
            !rendered.contains("Max-Age"),
            "server-side max_age must not appear in normal set: {rendered}"
        );
    }

    // --- build_delete_cookie --------------------------------------------------

    /// seshcookie-rs.AC3.5: a cookie-delete `Set-Cookie` carries an empty
    /// value, `Max-Age=0`, and an `Expires` attribute in the past. The
    /// `Path`, `Domain`, `Secure`, `HttpOnly`, and `SameSite` attributes
    /// match what a regular set would emit, so the browser unambiguously
    /// recognizes the delete as targeting the same cookie.
    #[test]
    fn build_delete_cookie_has_max_age_zero_and_past_expires_seshcookie_rs_ac3_5() {
        let config = SessionConfig::default();
        let cookie = build_delete_cookie(&config);
        let rendered = cookie.to_string();

        assert!(
            rendered.starts_with("session=;"),
            "delete must have empty value; got: {rendered}"
        );
        assert!(
            rendered.contains("Max-Age=0"),
            "delete must have Max-Age=0; got: {rendered}"
        );
        assert!(
            rendered.contains("Expires="),
            "delete must include an Expires attribute (in the past); got: {rendered}"
        );
        assert!(
            rendered.contains("Path=/"),
            "delete must reflect the configured Path; got: {rendered}"
        );
    }

    /// A delete cookie reflects the configured Domain so the browser-side
    /// cookie store matches the original set (without the matching Domain
    /// attribute the browser would not recognize the delete as targeting the
    /// same cookie).
    #[test]
    fn build_delete_cookie_reflects_configured_domain() {
        let config = SessionConfig::default().domain("x.test");
        let cookie = build_delete_cookie(&config);
        let rendered = cookie.to_string();
        assert!(
            rendered.contains("Domain=x.test"),
            "delete must reflect configured Domain; got: {rendered}"
        );
    }
}
