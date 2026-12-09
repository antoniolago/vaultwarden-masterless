//! Trusted devices: the proxy's own "remember this device" for SSO logins.
//!
//! Vaultwarden implements the checkbox as a 30-day JWT in
//! `devices.twofactor_remember`, handed to the client in the login response and
//! expected back as `TwoFactorToken` with `TwoFactorProvider = 5` (Remember) on
//! the following login. Bitwarden clients only look that token up **when they
//! know the account email** (`buildTwoFactor(twoFactor, email)` ->
//! `tokenService.getTwoFactorToken(email)`), and in an identifier-based SSO flow
//! (`#/sso?identifier=...`) nobody types one. So with `SSO_ONLY=true` the token is
//! stored on every tick and never presented: the user is challenged on each
//! load and the checkbox does nothing.
//!
//! The proxy cannot make the client send it, and it must not trust a
//! client-supplied device identifier - that would turn the second factor into
//! "knows a device UUID". It issues its own credential instead: a random secret
//! in an HttpOnly cookie, stored hashed in the masterless SQLite and bound to
//! the device that actually completed the second factor. When that cookie
//! matches, and Vaultwarden still holds a remember token for the same device,
//! the proxy fills in the field the client could not. Both sides must agree:
//! the cookie proves this browser passed 2FA, and the row in Vaultwarden proves
//! the user has not changed 2FA since - Vaultwarden clears it on every 2FA
//! change, so revocation is automatic.
//!
//! The token request itself is an OAuth2 form-encoded body (`grant_type=...`),
//! not the JSON the rest of the API uses, so both shapes are parsed here.

use actix_web::cookie::{time as cookie_time, Cookie, SameSite};
use base64::Engine as _;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::api::AppState;

/// Cookie carrying the proxy's own trusted-device secret.
pub const COOKIE_NAME: &str = "VWML_TRUSTED_DEVICE";

/// `TwoFactorType::Remember` in Vaultwarden (and Bitwarden). Without it the
/// server validates the token as the first enabled provider and rejects it.
const REMEMBER_PROVIDER: i32 = 5;

const TOKEN_BYTES: usize = 32;

/// Claims of the JWT Vaultwarden keeps in `devices.twofactor_remember`.
#[derive(Debug, Deserialize)]
pub struct RememberClaims {
    pub nbf: i64,
    pub exp: i64,
    pub sub: String,
    pub user_uuid: String,
}

/// The token request as the client sent it.
///
/// Bitwarden posts `application/x-www-form-urlencoded` (OAuth2), so `grant_type`
/// and `deviceIdentifier` are hidden in a query-string-shaped body; a JSON body
/// is accepted too, because that is what some clients and the tests use.
#[derive(Debug, Clone)]
pub enum TokenRequest {
    Json(Value),
    Form(Vec<(String, String)>),
}

impl TokenRequest {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if let Ok(value @ Value::Object(_)) = serde_json::from_slice::<Value>(body) {
            return Some(TokenRequest::Json(value));
        }
        let text = std::str::from_utf8(body).ok()?;
        if !text.contains('=') {
            return None;
        }
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(text.as_bytes())
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        (!pairs.is_empty()).then_some(TokenRequest::Form(pairs))
    }

    /// Field lookup, case-insensitive: the server accepts `two_factor_token`,
    /// `TwoFactorToken` and `twoFactorToken` alike.
    pub fn field(&self, name: &str) -> Option<&str> {
        match self {
            TokenRequest::Json(value) => value
                .as_object()?
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .and_then(|(_, value)| value.as_str()),
            TokenRequest::Form(pairs) => pairs
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str()),
        }
    }

    fn trim_field(&self, name: &str) -> Option<&str> {
        self.field(name).map(str::trim).filter(|value| !value.is_empty())
    }

    fn device(&self) -> Option<&str> {
        self.trim_field("deviceIdentifier")
            .or_else(|| self.trim_field("device_identifier"))
            .or_else(|| self.trim_field("DeviceIdentifier"))
    }

    fn two_factor_token(&self) -> Option<&str> {
        self.trim_field("TwoFactorToken")
            .or_else(|| self.trim_field("two_factor_token"))
            .or_else(|| self.trim_field("twoFactorToken"))
    }

    /// The device this request may be completed for, or `None` when the proxy
    /// must leave it alone: not an SSO callback, the client already sent a 2FA
    /// token (it knows better), or no device to bind the decision to.
    pub fn injection_candidate(&self) -> Option<&str> {
        let grant = self
            .trim_field("grant_type")
            .or_else(|| self.trim_field("grantType"))?;
        if !grant.eq_ignore_ascii_case("authorization_code") {
            return None;
        }
        if self.two_factor_token().is_some() {
            return None;
        }
        self.device()
    }

    /// The same request with the remembered token filled in.
    pub fn with_remember_token(self, token: &str) -> Option<Vec<u8>> {
        match self {
            TokenRequest::Json(mut value) => {
                let object = value.as_object_mut()?;
                object.insert("TwoFactorToken".to_string(), json!(token));
                object.insert("TwoFactorProvider".to_string(), json!(REMEMBER_PROVIDER));
                serde_json::to_vec(&value).ok()
            }
            TokenRequest::Form(mut pairs) => {
                pairs.retain(|(key, _)| {
                    !key.eq_ignore_ascii_case("TwoFactorToken")
                        && !key.eq_ignore_ascii_case("two_factor_token")
                        && !key.eq_ignore_ascii_case("TwoFactorProvider")
                        && !key.eq_ignore_ascii_case("two_factor_provider")
                });
                pairs.push(("TwoFactorToken".to_string(), token.to_string()));
                pairs.push((
                    "TwoFactorProvider".to_string(),
                    REMEMBER_PROVIDER.to_string(),
                ));
                let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                for (key, value) in &pairs {
                    serializer.append_pair(key, value);
                }
                Some(serializer.finish().into_bytes())
            }
        }
    }
}

/// A request the proxy completed on the client's behalf.
pub struct Prepared {
    pub body: Vec<u8>,
    pub device_uuid: String,
}

pub fn new_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Only the hash is stored: a copy of the SQLite file must not hand out device
/// trust for every browser that ever completed a login.
pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// The trusted-device value inside a `Cookie` header, if this request has one.
pub fn cookie_value(header: &str) -> Option<&str> {
    header.split(';').find_map(|part| {
        part.trim()
            .strip_prefix(COOKIE_NAME)
            .and_then(|rest| rest.strip_prefix('='))
            .map(str::trim)
            .filter(|value| !value.is_empty())
    })
}

/// `?name=value` out of a query string (URL-decoded), without pulling in a
/// parser for the two parameters this needs.
pub fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    let query = query?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// How long an SSO round-trip is allowed to take before its binding is dropped.
const FLOW_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Remember that this browser (the device cookie it presented) started an SSO
/// flow whose `state` is the given one.
pub async fn mark_authorize(state: &AppState, query: Option<&str>, cookie_header: &str) {
    if state.config.trusted_device_days == 0 {
        return;
    }
    let Some(cookie) = cookie_value(cookie_header) else {
        return;
    };
    let Some(state_param) = query_param(query, "state") else {
        return;
    };
    let mut flows = state.trusted_codes.lock().await;
    flows.retain(|_, (_, at)| at.elapsed() < FLOW_TTL);
    flows.insert(format!("s:{state_param}"), (cookie.to_string(), std::time::Instant::now()));
    tracing::debug!("trusted device: authorize bound state={state_param}");
}

/// Vaultwarden answered the IdP callback with a redirect to the app carrying its
/// own `code`: from here the code carries the binding, because the token POST that
/// will present it has no cookies. (The `code` in the callback itself belongs to
/// the IdP and never reaches the app, so this is called with the redirect's code.)
pub async fn bind_code(state: &AppState, state_param: Option<&str>, code: &str) {
    let Some(state_param) = state_param.map(str::to_string) else {
        return;
    };
    let mut flows = state.trusted_codes.lock().await;
    flows.retain(|_, (_, at)| at.elapsed() < FLOW_TTL);
    let bound = if let Some((cookie, _)) = flows.remove(&format!("s:{state_param}")) {
        flows.insert(format!("c:{code}"), (cookie, std::time::Instant::now()));
        true
    } else {
        false
    };
    tracing::debug!("trusted device: bind_code state={state_param} code_len={} bound={bound}", code.len());
}

/// The device cookie behind this login: presented directly when the request has
/// one, otherwise recovered from the OAuth code (`code` grants only), single use.
async fn presented_cookie(state: &AppState, cookie_header: &str, code: Option<&str>) -> Option<String> {
    if let Some(cookie) = cookie_value(cookie_header) {
        return Some(cookie.to_string());
    }
    let code = code?;
    let mut flows = state.trusted_codes.lock().await;
    flows.retain(|_, (_, at)| at.elapsed() < FLOW_TTL);
    flows.remove(&format!("c:{code}")).map(|(cookie, _)| cookie)
}

/// Verify a remember token against Vaultwarden's own key, issuer and expiry.
pub fn decode_remember(token: &str, key: &DecodingKey, domain: &str) -> Option<RememberClaims> {
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[format!("{domain}|2faremember")]);
    validation.validate_aud = false;
    decode::<RememberClaims>(token, key, &validation)
        .ok()
        .map(|data| data.claims)
}

/// Fill `TwoFactorToken` into an SSO token request when the browser presents a
/// trusted-device cookie that matches a live Vaultwarden remember token.
pub async fn prepare_request(
    state: &AppState,
    cookie_header: &str,
    body: &[u8],
) -> Option<Prepared> {
    if state.config.trusted_device_days == 0 {
        return None;
    }
    let vwdb = state.trusted_device_db.as_ref()?;
    let domain = state.config.domain.as_deref()?;

    let request = TokenRequest::parse(body)?;
    tracing::debug!(
        "trusted device: token request grant={:?} device={:?} client_token={} cookie={}",
        request.field("grant_type"),
        request.device(),
        request.two_factor_token().is_some(),
        !cookie_header.is_empty()
    );
    let device = request.injection_candidate()?.to_string();

    let Some(presented) = presented_cookie(state, cookie_header, request.field("code")).await else {
        tracing::debug!(
            "trusted device: no device cookie for this login (cookies={:?} has_code={})",
            cookie_header
                .split(';')
                .filter_map(|pair| pair.split('=').next())
                .map(str::trim)
                .collect::<Vec<_>>(),
            request.field("code").is_some()
        );
        return None;
    };
    let hash = hash_token(&presented);
    let (bound_device, expires_at) = state.db.get_trusted_device(&hash).ok()??;

    let now = chrono::Utc::now().timestamp();
    if expires_at <= now {
        let _ = state.db.delete_trusted_device(&hash);
        tracing::debug!("trusted device: cookie expired for device {bound_device}");
        return None;
    }
    if bound_device != device {
        // A cookie for another device proves nothing about this one.
        tracing::warn!(
            "trusted device: cookie is bound to {bound_device} but the login names {device} - not filling the token"
        );
        return None;
    }

    let rows = vwdb.device_remember_tokens(&device).await.ok()?;
    for (user_uuid, token) in rows {
        let Some(claims) = decode_remember(&token, &state.vw_decoding_key, domain) else {
            continue;
        };
        if claims.sub != device || claims.user_uuid != user_uuid || claims.exp <= now {
            continue;
        }
        if claims.nbf > now {
            tracing::warn!("trusted device: remember token for {device} is not valid yet");
            continue;
        }
        let body = request.with_remember_token(&token)?;
        tracing::info!(
            "trusted device: completed the 2FA step for device {device} from the stored remember token"
        );
        return Some(Prepared {
            body,
            device_uuid: device,
        });
    }

    tracing::debug!("trusted device: no usable remember token for device {device}");
    None
}

/// Hand the browser the proxy's device secret after a login that answered with
/// a remember token - the only moment a device can be bound. Any previous
/// secret for the same device is dropped first: one device, one cookie.
pub fn remember_cookie(
    state: &AppState,
    request_body: &[u8],
    response_body: &[u8],
    is_https: bool,
) -> Option<Cookie<'static>> {
    let days = state.config.trusted_device_days;
    if days == 0 {
        return None;
    }
    let domain = state.config.domain.as_deref()?;

    let request = TokenRequest::parse(request_body)?;
    let device = request.device()?.to_string();

    let response: Value = serde_json::from_slice(response_body).ok()?;
    let issued = response
        .get("TwoFactorToken")
        .or_else(|| response.get("twoFactorToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|token| !token.is_empty())?;

    let now = chrono::Utc::now().timestamp();
    let claims = decode_remember(issued, &state.vw_decoding_key, domain)?;
    if claims.nbf > now {
        return None;
    }
    if claims.sub != device {
        tracing::warn!(
            "trusted device: remember token names device {} but the login named {device} - no cookie issued",
            claims.sub
        );
        return None;
    }

    let expires_at = (now + (days as i64) * 86_400).min(claims.exp);
    let ttl = expires_at - now;
    if ttl <= 0 {
        return None;
    }

    if let Ok(removed) = state.db.purge_expired_trusted_devices(now) {
        if removed > 0 {
            tracing::debug!("trusted device: purged {removed} expired record(s)");
        }
    }

    let token = new_token();
    state
        .db
        .put_trusted_device(&hash_token(&token), &device, expires_at)
        .ok()?;
    tracing::info!("trusted device: bound device {device} for {ttl}s");

    let mut cookie = Cookie::build(COOKIE_NAME, token)
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(cookie_time::Duration::seconds(ttl));
    if is_https {
        cookie = cookie.secure(true);
    }
    Some(cookie.finish())
}

/// Drop the trust a browser presented: either Vaultwarden rejected it, or the
/// user left the device behind.
pub fn forget(state: &AppState, cookie_header: &str) -> Option<Cookie<'static>> {
    let token = cookie_value(cookie_header)?;
    let _ = state.db.delete_trusted_device(&hash_token(token));
    tracing::info!("trusted device: clearing a cookie Vaultwarden no longer honours");
    Some(
        Cookie::build(COOKIE_NAME, "")
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(cookie_time::Duration::seconds(0))
            .finish(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exactly what the web vault posts: OAuth2 form encoding.
    fn sso_form() -> String {
        [
            "grant_type=authorization_code",
            "code=abc",
            "code_verifier=verifier",
            "deviceIdentifier=0f9fb222-b7ee-4e39-8683-ccce4ec426cb",
            "deviceType=9",
            "client_id=web",
        ]
        .join("&")
    }

    fn sso_json() -> Value {
        json!({
            "grant_type": "authorization_code",
            "code": "abc",
            "deviceIdentifier": "0f9fb222-b7ee-4e39-8683-ccce4ec426cb",
            "deviceType": "9",
        })
    }

    #[test]
    fn hash_is_stable_and_distinct() {
        assert_eq!(hash_token("a"), hash_token("a"));
        assert_ne!(hash_token("a"), hash_token("b"));
        // The hash is what lands in the database: it must not contain the secret.
        assert!(!hash_token("secret").contains("secret"));
    }

    #[test]
    fn cookie_value_finds_only_our_cookie() {
        let header = "VW_SSO_BINDING=x; VWML_TRUSTED_DEVICE=abc123; VWML_ATTEMPT=1";
        assert_eq!(cookie_value(header), Some("abc123"));
        assert_eq!(cookie_value("VWML_TRUSTED_DEVICE=; other=1"), None);
        assert_eq!(cookie_value("other=1"), None);
    }

    #[test]
    fn an_sso_form_body_is_a_candidate() {
        let body = TokenRequest::parse(sso_form().as_bytes()).expect("form body");
        assert_eq!(
            body.injection_candidate(),
            Some("0f9fb222-b7ee-4e39-8683-ccce4ec426cb")
        );
    }

    #[test]
    fn an_sso_json_body_is_a_candidate() {
        let raw = serde_json::to_string(&sso_json()).unwrap();
        let body = TokenRequest::parse(raw.as_bytes()).expect("json body");
        assert_eq!(
            body.injection_candidate(),
            Some("0f9fb222-b7ee-4e39-8683-ccce4ec426cb")
        );
    }

    #[test]
    fn other_grants_are_left_alone() {
        let form = sso_form().replace("grant_type=authorization_code", "grant_type=refresh_token");
        let body = TokenRequest::parse(form.as_bytes()).unwrap();
        assert_eq!(body.injection_candidate(), None);
    }

    #[test]
    fn a_client_token_is_left_alone() {
        let form = format!("{}&TwoFactorToken=client-supplied", sso_form());
        assert_eq!(
            TokenRequest::parse(form.as_bytes()).unwrap().injection_candidate(),
            None
        );
        // A blank token is what the broken flow sends: that one is ours to fill.
        let blank = format!("{}&TwoFactorToken=+", sso_form());
        assert!(TokenRequest::parse(blank.as_bytes())
            .unwrap()
            .injection_candidate()
            .is_some());
    }

    #[test]
    fn a_request_without_a_device_is_not_a_candidate() {
        let form = sso_form().replace("deviceIdentifier=0f9fb222-b7ee-4e39-8683-ccce4ec426cb&", "");
        let body = TokenRequest::parse(form.as_bytes()).unwrap();
        assert_eq!(body.injection_candidate(), None);
    }

    #[test]
    fn filling_a_form_keeps_the_oauth_fields() {
        let body = TokenRequest::parse(sso_form().as_bytes()).unwrap();
        let filled = String::from_utf8(body.with_remember_token("jwt").unwrap()).unwrap();
        let parsed = TokenRequest::parse(filled.as_bytes()).unwrap();
        assert_eq!(parsed.field("TwoFactorToken"), Some("jwt"));
        assert_eq!(parsed.field("TwoFactorProvider"), Some("5"));
        assert_eq!(parsed.field("grant_type"), Some("authorization_code"));
        assert_eq!(parsed.field("code_verifier"), Some("verifier"));
        assert_eq!(
            parsed.field("deviceIdentifier"),
            Some("0f9fb222-b7ee-4e39-8683-ccce4ec426cb")
        );
    }

    #[test]
    fn filling_json_keeps_the_rest_of_the_request() {
        let raw = serde_json::to_string(&sso_json()).unwrap();
        let body = TokenRequest::parse(raw.as_bytes()).unwrap();
        let filled: Value = serde_json::from_slice(&body.with_remember_token("jwt").unwrap()).unwrap();
        assert_eq!(filled["TwoFactorToken"], json!("jwt"));
        assert_eq!(filled["TwoFactorProvider"], json!(REMEMBER_PROVIDER));
        assert_eq!(filled["code"], json!("abc"));
    }

    #[test]
    fn a_remember_token_from_another_issuer_is_not_ours() {
        // Anything that is not a JWT signed by Vaultwarden for this domain must
        // be refused, and refusing must not panic.
        let key = DecodingKey::from_secret(b"not-the-vaultwarden-key");
        assert!(decode_remember("not-a-jwt", &key, "https://cofre.example").is_none());
    }
}
