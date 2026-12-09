//! Trusted devices: the proxy's own "remember this device" for SSO logins.
//!
//! Vaultwarden implements the checkbox as a 30-day JWT in
//! `devices.twofactor_remember`, handed to the client in the login response and
//! expected back as `TwoFactorToken` with `TwoFactorProvider = 5` (Remember) on
//! the following login. Bitwarden clients only look that token up **when they
//! know the account email** (`buildTwoFactor(twoFactor, email)` →
//! `tokenService.getTwoFactorToken(email)`), and in an identifier-based SSO flow
//! (`#/sso?identifier=…`) nobody types one. So with `SSO_ONLY=true` the token is
//! stored on every tick and never presented: the user is challenged on each
//! load and the checkbox does nothing.
//!
//! The proxy cannot make the client send it, and it must not trust a
//! client-supplied device identifier — that would turn the second factor into
//! "knows a device UUID". It issues its own credential instead: a random secret
//! in an HttpOnly cookie, stored hashed in the masterless SQLite and bound to
//! the device that actually completed the second factor. When that cookie
//! matches, and Vaultwarden still holds a remember token for the same device,
//! the proxy fills in the field the client could not. Both sides must agree:
//! the cookie proves this browser passed 2FA, and the row in Vaultwarden proves
//! the user has not changed 2FA since — Vaultwarden clears it on every 2FA
//! change, so revocation is automatic.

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

fn body_device(body: &Value) -> Option<&str> {
    body.get("deviceIdentifier")
        .or_else(|| body.get("DeviceIdentifier"))
        .or_else(|| body.get("device_identifier"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|device| !device.is_empty())
}

fn body_two_factor_token(body: &Value) -> Option<&str> {
    body.get("TwoFactorToken")
        .or_else(|| body.get("twoFactorToken"))
        .or_else(|| body.get("two_factor_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

/// The device this request may be completed for.
///
/// `None` means "leave the request alone": not an SSO callback, the client
/// already sent a 2FA token (it knows better than the proxy), or the request
/// does not name a device to bind the decision to.
pub fn injection_candidate(body: &Value) -> Option<&str> {
    let grant = body
        .get("grant_type")
        .or_else(|| body.get("grantType"))
        .and_then(Value::as_str)?;
    if !grant.eq_ignore_ascii_case("authorization_code") {
        return None;
    }
    if body_two_factor_token(body).is_some() {
        return None;
    }
    body_device(body)
}

/// Add the remembered token to a token request.
pub fn with_two_factor_token(mut body: Value, token: &str) -> Option<Vec<u8>> {
    let object = body.as_object_mut()?;
    object.insert("TwoFactorToken".to_string(), json!(token));
    object.insert("TwoFactorProvider".to_string(), json!(REMEMBER_PROVIDER));
    serde_json::to_vec(&body).ok()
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
    let vwdb = state.provisioning.as_ref().map(|p| &p.db)?;
    let domain = state.config.domain.as_deref()?;

    let json: Value = serde_json::from_slice(body).ok()?;
    let device = injection_candidate(&json)?.to_string();

    let presented = cookie_value(cookie_header)?;
    let hash = hash_token(presented);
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
            "trusted device: cookie is bound to {bound_device} but the login names {device} — not filling the token"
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
        let body = with_two_factor_token(json, &token)?;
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
/// a remember token — the only moment a device can be bound. Any previous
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

    let request: Value = serde_json::from_slice(request_body).ok()?;
    let device = body_device(&request)?.to_string();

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
            "trusted device: remember token names device {} but the login named {device} — no cookie issued",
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

    fn sso_body() -> Value {
        json!({
            "grant_type": "authorization_code",
            "code": "abc",
            "code_verifier": "verifier",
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
    fn injection_candidate_accepts_an_sso_login() {
        let body = sso_body();
        assert_eq!(
            injection_candidate(&body),
            Some("0f9fb222-b7ee-4e39-8683-ccce4ec426cb")
        );
    }

    #[test]
    fn injection_candidate_ignores_other_grants() {
        let mut body = sso_body();
        body["grant_type"] = json!("refresh_token");
        assert_eq!(injection_candidate(&body), None);
    }

    #[test]
    fn injection_candidate_leaves_a_client_token_alone() {
        let mut body = sso_body();
        body["TwoFactorToken"] = json!("client-supplied");
        assert_eq!(injection_candidate(&body), None);
        // A blank token is what the broken flow sends: that one is ours to fill.
        body["TwoFactorToken"] = json!("   ");
        assert!(injection_candidate(&body).is_some());
    }

    #[test]
    fn injection_candidate_needs_a_device() {
        let mut body = sso_body();
        body.as_object_mut().unwrap().remove("deviceIdentifier");
        assert_eq!(injection_candidate(&body), None);
    }

    #[test]
    fn filling_the_token_keeps_the_rest_of_the_request() {
        let filled = with_two_factor_token(sso_body(), "jwt").expect("body");
        let parsed: Value = serde_json::from_slice(&filled).unwrap();
        assert_eq!(parsed["TwoFactorToken"], json!("jwt"));
        assert_eq!(parsed["TwoFactorProvider"], json!(REMEMBER_PROVIDER));
        assert_eq!(parsed["grant_type"], json!("authorization_code"));
        assert_eq!(parsed["code"], json!("abc"));
    }

    #[test]
    fn a_remember_token_from_another_issuer_is_not_ours() {
        // Anything that is not a JWT signed by Vaultwarden for this domain must
        // be refused, and refusing must not panic.
        let key = DecodingKey::from_secret(b"not-the-vaultwarden-key");
        assert!(decode_remember("not-a-jwt", &key, "https://cofre.example").is_none());
    }
}
